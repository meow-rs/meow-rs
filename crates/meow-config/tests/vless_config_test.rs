//! Config parser tests for `type: vless` proxies (§D from the test plan).
//!
//! All tests run under the default feature set (`vless` + `vless-vision`).
//!
//! # Test plan coverage (D-series)
//!
//! | ID | Description |
//! |----|-------------|
//! | D1  | `parse_vless_minimal_ok`                         — required-only fields load |
//! | D2  | `parse_vless_all_fields_roundtrip`               — all documented fields |
//! | D3  | `parse_vless_flow_empty_string_ok`               — `flow: ""` → no error |
//! | D4  | `parse_vless_flow_absent_ok`                     — absent flow → no error |
//! | D5  | `parse_vless_flow_vision_ok`                     — vision + tls → no error |
//! | D6  | `parse_vless_flow_unknown_hard_errors`           — unknown flow → hard error |
//! | D7  | `parse_vless_flow_deprecated_direct_hard_errors` — xtls-rprx-direct → hard error |
//! | D8  | `parse_vless_flow_deprecated_splice_hard_errors` — xtls-rprx-splice → hard error |
//! | D9  | `parse_vless_reality_opts_*`                     — REALITY config validation |
//! | D10 | `parse_vless_tls_false_plain_warns_once`         — tls: false warns + loads |
//! | D11 | `parse_vless_tls_false_no_duplicate_warn`        — warn fires once per load (not globally) |
//! | D12 | `parse_vless_vision_without_tls_hard_errors`     — vision + no TLS → hard error |
//! | D13 | `parse_vless_vision_over_{grpc,ws,h2,…}_rejected` — vision + non-tcp network → hard error |
//! | D14 | `parse_vless_encryption_non_none_hard_errors`    — encryption: aes-128-gcm → hard error |
//! | D15 | `parse_vless_encryption_empty_string_accepted`   — encryption: "" → ok |
//! | D16 | `parse_vless_mux_enabled_loads_with_sing_mux`   — smux loads (h2mux default) |
//! | D17 | `parse_vless_vision_udp_true_warns_once`         — vision + udp warns + loads |
//! | D18 | `parse_vless_uuid_hex_and_dashed_both_accepted`  — both UUID forms ok |
//! | D19 | `parse_vless_uuid_invalid_hard_errors`           — bad uuid → hard error |
//! | D20 | `parse_vless_server_domain_over_255_errors`      — server > 255 bytes → hard error |

use std::sync::{Arc, Mutex};

use meow_config::load_config_from_str;
use tracing_subscriber::fmt::MakeWriter;

// ─── Warn-capture helper ─────────────────────────────────────────────────────

/// A `MakeWriter` that captures all log lines into a `Vec<String>`.
#[derive(Clone)]
struct CapWriter {
    lines: Arc<Mutex<Vec<String>>>,
    buf: Arc<Mutex<String>>,
}

impl CapWriter {
    fn new() -> Self {
        Self {
            lines: Arc::new(Mutex::new(Vec::new())),
            buf: Arc::new(Mutex::new(String::new())),
        }
    }

    fn captured(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

impl std::io::Write for CapWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let s = String::from_utf8_lossy(data).to_string();
        let mut b = self.buf.lock().unwrap();
        b.push_str(&s);
        if b.contains('\n') {
            let mut log = self.lines.lock().unwrap();
            for line in b.split('\n') {
                let t = line.trim();
                if !t.is_empty() {
                    log.push(t.to_string());
                }
            }
            b.clear();
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CapWriter {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// Capture tracing WARN lines emitted while `fut` runs; return `(result, captured)`.
async fn with_warn_capture_async<Fut, R>(fut: Fut) -> (R, Vec<String>)
where
    Fut: std::future::Future<Output = R>,
{
    use tracing::span::{Attributes, Id, Record};
    use tracing::subscriber::Interest;
    use tracing::{Event, Metadata, Subscriber};

    struct Fallback;

    impl Subscriber for Fallback {
        fn register_callsite(&self, _: &'static Metadata<'static>) -> Interest {
            Interest::sometimes()
        }
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            false
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        let _ = tracing::subscriber::set_global_default(Fallback);
    });

    let cap = CapWriter::new();
    let cap_clone = cap.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(cap)
        .with_ansi(false)
        .with_level(true)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let _guard = tracing::subscriber::set_default(sub);
    let result = fut.await;
    drop(_guard);
    (result, cap_clone.captured())
}

// ─── Base YAML helpers ───────────────────────────────────────────────────────

const MINIMAL_VLESS: &str = r#"
proxies:
  - name: test-vless
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
"#;

// ─── D1: minimal required fields ─────────────────────────────────────────────

/// D1: `parse_vless_minimal_ok`
///
/// Minimal valid VLESS config (name, type, server, port, uuid) loads without error.
#[tokio::test]
async fn parse_vless_minimal_ok() {
    let config = load_config_from_str(MINIMAL_VLESS)
        .await
        .expect("minimal VLESS must load");
    assert!(
        config.proxies.get("test-vless").is_some_and(|p| p.alive()),
        "proxy 'test-vless' must be registered"
    );
}

// ─── D2: all documented fields ────────────────────────────────────────────────

/// D2: `parse_vless_all_fields_roundtrip`
///
/// All documented fields parse without error.  `flow` is covered by D5:
/// Vision needs `network: tcp` (D13), so it cannot ride this ws config.
#[tokio::test]
async fn parse_vless_all_fields_roundtrip() {
    let yaml = r#"
proxies:
  - name: full-vless
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    udp: true
    servername: cdn.example.com
    skip-cert-verify: false
    alpn:
      - h2
      - http/1.1
    network: ws
    ws-opts:
      path: /vless
      headers:
        Host: example.com
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("all-fields VLESS must load");
    assert!(config.proxies.get("full-vless").is_some_and(|p| p.alive()));
}

// ─── D3: flow: "" → ok ────────────────────────────────────────────────────────

/// D3: `parse_vless_flow_empty_string_ok`
///
/// `flow: ""` is equivalent to no flow — must not hard-error.
#[tokio::test]
async fn parse_vless_flow_empty_string_ok() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: ""
"#;
    load_config_from_str(yaml)
        .await
        .expect("flow: empty string must parse OK");
}

// ─── D4: no flow key → ok ─────────────────────────────────────────────────────

/// D4: `parse_vless_flow_absent_ok`
///
/// Absent `flow:` key is identical to `flow: ""` — no error.
#[tokio::test]
async fn parse_vless_flow_absent_ok() {
    load_config_from_str(MINIMAL_VLESS)
        .await
        .expect("absent flow must parse OK");
}

// ─── D5: flow: xtls-rprx-vision + tls: true → ok ─────────────────────────────

/// D5: `parse_vless_flow_vision_ok`
///
/// `flow: "xtls-rprx-vision"` with `tls: true` parses successfully.
/// Acceptance criterion #5.
#[tokio::test]
async fn parse_vless_flow_vision_ok() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    flow: "xtls-rprx-vision"
"#;
    load_config_from_str(yaml)
        .await
        .expect("flow: xtls-rprx-vision with tls: true must parse OK");
}

// ─── D6: unknown flow → hard error (proxy skipped) ───────────────────────────

/// D6: `parse_vless_flow_unknown_hard_errors`
///
/// Unknown flow string → proxy parse error; proxy is absent from config.
/// The config loader warns-and-skips (does not crash the full config load).
/// upstream: `adapter/outbound/vless.go` ignores unknown flows.
/// NOT accepted — Class A per ADR-0002: unknown flow may skip security processing.
#[tokio::test]
async fn parse_vless_flow_unknown_hard_errors() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: "xtls-rprx-unknown"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with unknown flow must be skipped (not registered)"
    );
}

// ─── D7: flow: xtls-rprx-direct → proxy skipped ──────────────────────────────

/// D7: `parse_vless_flow_deprecated_direct_hard_errors`
///
/// `flow: "xtls-rprx-direct"` → proxy parse error; proxy absent from config.
/// upstream: `adapter/outbound/vless.go` accepts this as a deprecated alias.
/// NOT accepted — Class A per ADR-0002: security regression vs Vision.
#[tokio::test]
async fn parse_vless_flow_deprecated_direct_hard_errors() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: "xtls-rprx-direct"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with xtls-rprx-direct flow must be skipped (deprecated — Class A)"
    );
}

// ─── D8: flow: xtls-rprx-splice → proxy skipped ──────────────────────────────

/// D8: `parse_vless_flow_deprecated_splice_hard_errors`
///
/// `flow: "xtls-rprx-splice"` → proxy parse error; proxy absent from config.
/// upstream: `adapter/outbound/vless.go` accepts as deprecated.
/// NOT accepted — Class A per ADR-0002.
#[tokio::test]
async fn parse_vless_flow_deprecated_splice_hard_errors() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    flow: "xtls-rprx-splice"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with xtls-rprx-splice flow must be skipped (deprecated — Class A)"
    );
}

// ─── D9: reality-opts parsing ────────────────────────────────────────────────

/// D9: `parse_vless_reality_opts_requires_fingerprint`
///
/// Reality is tied to a uTLS fingerprint upstream; require the field at config
/// time so the user cannot accidentally get plain TLS semantics.
#[tokio::test]
async fn parse_vless_reality_opts_requires_fingerprint() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with reality-opts but no client-fingerprint must be skipped"
    );
}

/// Issue #974: the verbatim-mihomo shape — `global-client-fingerprint`
/// at the top level only, REALITY nodes omitting `client-fingerprint`.
/// The node inherits the global and passes the uTLS gate.
#[tokio::test]
async fn global_client_fingerprint_satisfies_vless_reality_nodes() {
    let yaml = r#"
global-client-fingerprint: chrome
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    reality-opts:
      public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
"#;
    let config = load_config_from_str(yaml).await.expect("config must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "the REALITY node must inherit the global fingerprint"
    );
}

#[tokio::test]
async fn parse_vless_reality_opts_requires_tls_true() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with reality-opts but tls=false must be skipped"
    );
}

#[tokio::test]
async fn parse_vless_reality_ignores_ech_opts() {
    let node = |ech_config: &str| {
        format!(
            r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
    ech-opts:
      enable: true
      config: "{ech_config}"
"#
        )
    };
    let config = load_config_from_str(&node("AAECAw=="))
        .await
        .expect("config must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "ech-opts on a REALITY node is ignored, as in mihomo"
    );
    let config = load_config_from_str(&node("not-base64!"))
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "a malformed ech-opts.config is still refused, as in mihomo"
    );
}

#[tokio::test]
async fn parse_vless_reality_opts_invalid_public_key_skipped() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: abc123
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with invalid REALITY public key must be skipped"
    );
}

#[tokio::test]
async fn parse_vless_reality_opts_invalid_short_id_skipped() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
      short-id: 001122334455667788
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with >8-byte REALITY short-id must be skipped"
    );
}

/// REALITY must load on any build that has the `vless` feature — it no longer
/// needs `boring-tls`. Release targets where boring-sys cannot be compiled
/// (i686 musl, MIPS, windows-gnu, iOS) used to warn-and-skip every REALITY
/// proxy, which read as "vless just doesn't work" (issue #377); armv7 musl
/// has since gained a release build (PR #744).
#[tokio::test]
async fn parse_vless_reality_opts_valid_loads_without_boring_tls() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
      short-id: "0011223344556677"
      support-x25519mlkem768: false
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("valid REALITY VLESS config must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "valid REALITY VLESS proxy must be registered"
    );
}

/// Subscription generators (e.g. Clash Verge) emit `short-id: null` when the
/// server has no short-id; mihomo treats it as absent and the node works.
/// Rejecting the explicit null silently dropped every such VLESS node (#388).
#[tokio::test]
async fn parse_vless_reality_opts_null_short_id_treated_as_absent() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
      short-id: null
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("REALITY VLESS config with null short-id must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "REALITY VLESS proxy with `short-id: null` must be registered, not dropped"
    );
}

/// An unquoted all-decimal `short-id` (e.g. `short-id: 1234`) parses as a
/// YAML integer, not a string. mihomo's weakly-typed decoder coerces it back
/// to its decimal digits before hex-decoding, so the identical subscription
/// works there; without matching coercion the node is silently dropped (#408).
/// The coercion also emits a warn telling the operator to quote the value
/// if they meant the literal digits (leading zeros are otherwise lost).
#[tokio::test]
async fn parse_vless_reality_opts_numeric_short_id_coerced_to_string() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
      short-id: 1234
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("REALITY VLESS config with unquoted numeric short-id must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "REALITY VLESS proxy with unquoted numeric short-id must be registered, not dropped"
    );
    let warn_count = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.contains("short-id") && l.contains("quote"))
        .count();
    assert!(
        warn_count >= 1,
        "a WARN about the coerced numeric short-id (with a quoting hint) must be emitted; \
         captured lines: {lines:?}"
    );
}

/// `short-id: 0x1f` parses as the YAML integer 31 (not the hex string "1f").
/// Pin the exact (lossy) coercion mihomo's decoder performs: the integer is
/// reformatted to its decimal string ("31") and hex-decoded from there, same
/// as a literal `short-id: "31"` would be — a real footgun for anyone who
/// wrote `0x1f` expecting it to be read as hex digits "1f". The coercion
/// must warn so operators who meant the literal digits know to quote the
/// value instead of leaving it as a bare YAML number.
#[tokio::test]
async fn parse_vless_reality_opts_hex_literal_short_id_decimal_coerced() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
      short-id: 0x1f
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("REALITY VLESS config with `0x1f` short-id must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "REALITY VLESS proxy with `short-id: 0x1f` must be registered, not dropped"
    );
    let warn_count = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.contains("short-id") && l.contains("quote"))
        .count();
    assert!(
        warn_count >= 1,
        "a WARN about the coerced `0x1f` short-id (with a quoting hint) must be emitted; \
         captured lines: {lines:?}"
    );
}

/// A leading-zero all-decimal `short-id` (e.g. `short-id: 0012`, unquoted)
/// is a known serde-saphyr divergence: where serde_norway kept `0012` the
/// string `"0012"` (so the exact hex-decoded bytes `0x00 0x12` survived),
/// saphyr resolves a leading-zero decimal as the float `12.0`. The
/// `Number` arm in `parse_vless` only coerces integers (`as_u64`/`as_i64`
/// reject `12.0`), so the node now fails `must be a hex string` and is
/// dropped — the correct form is quoting, which keeps the leading zero
/// through the `as_str()` branch. Pinned so a future resolver change that
/// alters leading-zero handling is caught here rather than silently
/// reintroducing (or re-fixing) the byte-loss bug the review finding
/// described.
#[tokio::test]
async fn parse_vless_reality_opts_leading_zero_short_id_drops_unquoted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    client-fingerprint: chrome
    reality-opts:
      public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
      short-id: 0012
"#;
    let (result, _lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("config loads: the bad node is dropped, not fatal");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "unquoted `short-id: 0012` resolves as the float 12.0 and the node is \
         rejected as `must be a hex string`"
    );

    // Quoting keeps the leading zero through the `as_str()` branch — the
    // node registers with the intended `0x00 0x12` bytes.
    let quoted = yaml.replace("short-id: 0012", "short-id: \"0012\"");
    let (result, _lines) = with_warn_capture_async(load_config_from_str(&quoted)).await;
    let config = result.expect("quoted short-id config must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "`short-id: \"0012\"` stays a string and the node registers"
    );
}

// ─── D10: tls: false + plain VLESS → warn once, loads ok ─────────────────────

/// D10: `parse_vless_tls_false_plain_warns_once`
///
/// `tls: false` with plain VLESS → struct loads OK, at least one warn with "tls"
/// or "plaintext".
/// Class B per ADR-0002: same destination, absent crypto.
/// upstream: `adapter/outbound/vless.go` silently passes through.
/// NOT hard-error — user gets a working connection, just unencrypted.
#[tokio::test]
async fn parse_vless_tls_false_plain_warns_once() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: false
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("tls: false must not be a hard error");
    let warn_count = lines
        .iter()
        .filter(|l| {
            l.contains("WARN")
                && (l.to_lowercase().contains("tls") || l.to_lowercase().contains("plaintext"))
        })
        .count();
    assert!(
        warn_count >= 1,
        "at least one WARN about plaintext must be emitted; captured lines: {lines:?}"
    );
}

// ─── D11: tls: false warn fires per load, not globally ───────────────────────

/// D11: `parse_vless_tls_false_no_duplicate_warn`
///
/// Load the same YAML twice; assert warn fires once per `load_config_from_str` call,
/// not suppressed after the first process-lifetime occurrence.
/// Guards against accidental `std::sync::Once` suppression.
/// Class B per ADR-0002.
#[tokio::test]
async fn parse_vless_tls_false_no_duplicate_warn() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: false
"#;

    // First load
    let (r1, lines1) = with_warn_capture_async(load_config_from_str(yaml)).await;
    r1.expect("first load ok");
    let c1 = lines1
        .iter()
        .filter(|l| {
            l.contains("WARN")
                && (l.to_lowercase().contains("tls") || l.to_lowercase().contains("plaintext"))
        })
        .count();

    // Second load
    let (r2, lines2) = with_warn_capture_async(load_config_from_str(yaml)).await;
    r2.expect("second load ok");
    let c2 = lines2
        .iter()
        .filter(|l| {
            l.contains("WARN")
                && (l.to_lowercase().contains("tls") || l.to_lowercase().contains("plaintext"))
        })
        .count();

    assert!(
        c1 >= 1,
        "warn must fire on first load; first-load lines: {lines1:?}"
    );
    assert!(
        c2 >= 1,
        "warn must fire on second load too (not suppressed globally); second-load lines: {lines2:?}"
    );
}

// ─── D12: vision + no TLS → proxy skipped ────────────────────────────────────

/// D12: `parse_vless_vision_without_tls_hard_errors`
///
/// `flow: "xtls-rprx-vision"` with `tls: false` and no TLS-enforcing transport →
/// proxy parse error; proxy absent from config.
/// Class A per ADR-0002: Vision without outer TLS is a no-op the user did not intend.
#[tokio::test]
async fn parse_vless_vision_without_tls_hard_errors() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: false
    flow: "xtls-rprx-vision"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with vision + no TLS must be skipped (Vision without TLS is a no-op — Class A)"
    );
}

// ─── D13: vision + non-tcp network → proxy skipped ───────────────────────────

/// Load a TLS Vision node over `network` and assert it is skipped with the
/// network error.
async fn assert_vision_network_rejected(network: &str, tls: bool) {
    let yaml = format!(
        r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: {tls}
    network: {network}
    flow: "xtls-rprx-vision"
"#
    );
    let (result, lines) = with_warn_capture_async(load_config_from_str(&yaml)).await;
    let config = result.expect("invalid proxy must not fail the whole config");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "vision over {network} must be skipped"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("only works over `network: tcp`")),
        "expected the vision network error; {lines:?}"
    );
}

/// D13: `parse_vless_vision_over_grpc_rejected`
///
/// Issue #495 item 5: Vision's DIRECT mode switches to the socket right
/// under the outer TLS, which gRPC / WebSocket / h2 / HTTPUpgrade / XHTTP
/// framing does not expose; Xray's inbound rejects such a node ("XTLS only
/// supports TLS and REALITY directly") and mihomo's client refuses it too.
/// This used to be accepted (grpc even without `tls: true`).
#[tokio::test]
async fn parse_vless_vision_over_grpc_rejected() {
    assert_vision_network_rejected("grpc", false).await;
    assert_vision_network_rejected("grpc", true).await;
}

/// D13b: vision + `network: ws` → hard error (see D13).
#[tokio::test]
async fn parse_vless_vision_over_ws_rejected() {
    assert_vision_network_rejected("ws", true).await;
}

/// D13c: vision + `network: h2` → hard error (see D13).
#[tokio::test]
async fn parse_vless_vision_over_h2_rejected() {
    assert_vision_network_rejected("h2", false).await;
    assert_vision_network_rejected("h2", true).await;
}

/// D13d: vision + `network: httpupgrade` / `xhttp` → hard error (see D13).
#[tokio::test]
async fn parse_vless_vision_over_httpupgrade_and_xhttp_rejected() {
    assert_vision_network_rejected("httpupgrade", true).await;
    assert_vision_network_rejected("xhttp", true).await;
}

/// D13e: with VLESS `encryption` the earlier Vision gate still applies
/// (`tls: true` or a grpc/h2 network): Xray runs Vision over the encryption
/// layer on any transport, so D13 does not narrow this path.
#[cfg(feature = "vless-encryption")]
#[tokio::test]
async fn parse_vless_vision_with_encryption_keeps_transport_gate() {
    let yaml = r#"
proxies:
  - name: enc-ws
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: ws
    flow: "xtls-rprx-vision"
    encryption: mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW
  - name: enc-grpc
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: false
    network: grpc
    flow: "xtls-rprx-vision"
    encryption: mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW
  - name: enc-plain
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: false
    flow: "xtls-rprx-vision"
    encryption: mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("invalid proxy must not fail the whole config");
    assert!(config.proxies.get("enc-ws").is_some_and(|p| p.alive()));
    assert!(config.proxies.get("enc-grpc").is_some_and(|p| p.alive()));
    assert!(
        !config.proxies.get("enc-plain").is_some_and(|p| p.alive()),
        "vision + encryption over plain tcp stays rejected"
    );
}

// ─── D14: encryption: non-none → proxy skipped ───────────────────────────────

/// D14: `parse_vless_encryption_non_none_hard_errors`
///
/// `encryption: "aes-128-gcm"` → proxy parse error; proxy absent from config.
/// upstream: also errors on non-"none" values — this is a match, not a divergence.
#[tokio::test]
async fn parse_vless_encryption_non_none_hard_errors() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    encryption: "aes-128-gcm"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with non-none encryption must be skipped"
    );
}

// ─── D15: encryption: "" → ok ────────────────────────────────────────────────

/// D15: `parse_vless_encryption_empty_string_accepted`
///
/// `encryption: ""` is equivalent to `"none"` per spec — must parse OK.
#[tokio::test]
async fn parse_vless_encryption_empty_string_accepted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    encryption: ""
"#;
    load_config_from_str(yaml)
        .await
        .expect("encryption: empty string must be accepted");
}

/// D15b: `parse_vless_encryption_issue_301`
///
/// The post-quantum `encryption: mlkem768x25519plus…` line from the issue #301
/// 3x-ui config — using the reporter's exact key, whose base64 has non-canonical
/// trailing bits (Go decodes it; strict decoders would not). The proxy builds
/// with the `vless-encryption` feature and is skipped (with a feature-pointing
/// error) without it.
///
/// (REALITY is exercised separately — `reality-opts` additionally needs the
/// `boring-tls` feature, which the shipping app build enables.)
#[tokio::test]
async fn parse_vless_encryption_issue_301() {
    let yaml = r#"
proxies:
  - name: vpn26
    type: vless
    server: vpn26.abc.com
    port: 443
    uuid: 55f4ad8f-7ab1-4786-9130-d107e0b9dcdb
    udp: true
    tls: true
    servername: aws.amazon.com
    network: tcp
    encryption: mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW
    client-fingerprint: chrome
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip if feature absent)");

    #[cfg(feature = "vless-encryption")]
    assert!(
        config.proxies.get("vpn26").is_some_and(|p| p.alive()),
        "issue #301 encryption config must build a proxy with the vless-encryption feature"
    );
    #[cfg(not(feature = "vless-encryption"))]
    assert!(
        !config.proxies.get("vpn26").is_some_and(|p| p.alive()),
        "mlkem768x25519plus encryption must be skipped without the vless-encryption feature"
    );
}

// ─── D16: mux enabled → sing-mux attached ────────────────────────────────────

/// D16: `parse_vless_mux_enabled_loads_with_sing_mux`
///
/// `smux: { enabled: true }` → parse succeeds and the adapter is wired for
/// sing-mux multiplexing (default protocol h2mux, matching mihomo).  No mux
/// warn is emitted — the feature is implemented.
/// Interop note: server must be sing-box / mihomo based (Xray-only servers
/// speak Mux.Cool, not this protocol).
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_enabled_loads_with_sing_mux() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    smux:
      enabled: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("mux enabled must not be a hard error");
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(
        mux_warns, 0,
        "mux is implemented: no mux warn expected; captured lines: {lines:?}"
    );
}

/// D16b: explicit `protocol: h2mux` → accepted without warn.
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_h2mux_accepted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
      protocol: h2mux
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("h2mux mux must load");
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(
        mux_warns, 0,
        "h2mux is implemented: no warn expected; captured lines: {lines:?}"
    );
}

/// D16e: unknown mux protocol → proxy rejected with a loud warn (meow's
/// warn+skip parse semantics; mihomo hard-errors on the same input).
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_unknown_protocol_rejects_proxy() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
      protocol: not-a-protocol
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("unknown mux protocol must not fail the whole config");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with unknown mux protocol must be skipped"
    );
    let warns = lines
        .iter()
        .filter(|l| l.contains("unknown mux protocol"))
        .count();
    assert!(
        warns >= 1,
        "expected an unknown-mux-protocol warn; {lines:?}"
    );
}

/// D16f: `protocol: muxcool` on VLESS → accepted (Xray Mux.Cool).
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_muxcool_accepted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
      protocol: muxcool
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("muxcool mux must load");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "muxcool proxy must be kept"
    );
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(mux_warns, 0, "muxcool is implemented: no warn expected");
}

/// D16f2 (issue #424): `flow: xtls-rprx-vision` + `protocol: muxcool` on
/// VLESS → accepted. Xray's own Mux.Cool signaling rides inside the VLESS
/// request that Vision splices, and this combination is live-tested against
/// a real Xray node (docs/specs/proxy-mux.md "Test Plan" items 2-3); only
/// the sing-mux protocols (smux/yamux/h2mux) are incompatible with Vision.
#[cfg(all(feature = "mux", feature = "vless-vision"))]
#[tokio::test]
async fn parse_vless_vision_muxcool_accepted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    flow: "xtls-rprx-vision"
    mux:
      enabled: true
      protocol: muxcool
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("vision + muxcool must load (issue #424)");
    assert!(
        config.proxies.get("v").is_some_and(|p| p.alive()),
        "vision + muxcool proxy must be kept"
    );
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(
        mux_warns, 0,
        "vision + muxcool is implemented: no warn expected; captured lines: {lines:?}"
    );
}

/// D16f3 (issue #424): `flow: xtls-rprx-vision` + a sing-mux protocol
/// (default h2mux) on VLESS → hard error. sing-box and Xray both reject
/// XTLS + sing-mux; this remains gated even though `protocol: muxcool` is
/// now accepted above.
#[cfg(all(feature = "mux", feature = "vless-vision"))]
#[tokio::test]
async fn parse_vless_vision_singmux_rejected() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    flow: "xtls-rprx-vision"
    mux:
      enabled: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("invalid proxy must not fail the whole config");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "vision + sing-mux (h2mux default) node must be skipped"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("incompatible with sing-mux")),
        "expected a sing-mux incompatibility warn; {lines:?}"
    );
}

/// D16g: `protocol: muxcool` on Trojan → rejected (VLESS/VMess-only protocol;
/// trojan's CommandMux is smux, not Mux.Cool frames).
#[cfg(all(feature = "mux", feature = "trojan"))]
#[tokio::test]
async fn parse_trojan_mux_muxcool_rejected() {
    let yaml = r#"
proxies:
  - name: t
    type: trojan
    server: example.com
    port: 443
    password: pw
    mux:
      enabled: true
      protocol: muxcool
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("invalid proxy must not fail the whole config");
    assert!(
        !config.proxies.get("t").is_some_and(|p| p.alive()),
        "trojan node with muxcool must be skipped"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("muxcool") && l.contains("VLESS")),
        "expected a VLESS/VMess-only warn; {lines:?}"
    );
}

/// D16h: sing-mux on Shadowsocks → accepted (default h2mux).
#[cfg(all(feature = "mux", feature = "ss"))]
#[tokio::test]
async fn parse_ss_mux_singmux_accepted() {
    let yaml = r#"
proxies:
  - name: s
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: pw
    mux:
      enabled: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("ss mux must load");
    assert!(
        config.proxies.get("s").is_some_and(|p| p.alive()),
        "ss proxy must be kept"
    );
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(mux_warns, 0, "ss sing-mux is implemented: no warn expected");
}

/// D16h2: the canonical mihomo `smux:` key on Shadowsocks → accepted
/// (same block as the legacy `mux:` alias, which stays covered above).
#[cfg(all(feature = "mux", feature = "ss"))]
#[tokio::test]
async fn parse_ss_smux_key_accepted() {
    let yaml = r#"
proxies:
  - name: s
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: pw
    smux:
      enabled: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("ss smux: must load");
    assert!(
        config.proxies.get("s").is_some_and(|p| p.alive()),
        "ss proxy must be kept"
    );
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(mux_warns, 0, "smux: key is canonical: no warn expected");
}

/// D16i: `protocol: muxcool` on Shadowsocks → rejected (VLESS/VMess-only).
#[cfg(all(feature = "mux", feature = "ss"))]
#[tokio::test]
async fn parse_ss_mux_muxcool_rejected() {
    let yaml = r#"
proxies:
  - name: s
    type: ss
    server: example.com
    port: 8388
    cipher: aes-128-gcm
    password: pw
    mux:
      enabled: true
      protocol: muxcool
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("invalid proxy must not fail the whole config");
    assert!(
        !config.proxies.get("s").is_some_and(|p| p.alive()),
        "ss node with muxcool must be skipped"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("muxcool") && l.contains("VLESS")),
        "expected a VLESS/VMess-only warn; {lines:?}"
    );
}

/// D16j / D16j2 / D16k: VMess mux blocks that must load with no mux warn.
///
/// * D16j  — sing-mux via the legacy `mux:` alias (default protocol h2mux).
/// * D16j2 — the canonical mihomo `smux:` key (same block as the legacy alias).
/// * D16k  — `protocol: muxcool`: CommandMux 0x03 is the VMess request
///   header's native mux signaling; sing-vmess routes it to
///   `HandleMuxConnection`.
///
/// Every case runs even if an earlier one fails; failures are reported
/// together with their label.
#[cfg(all(feature = "mux", feature = "vmess"))]
#[tokio::test]
async fn parse_vmess_mux_protocol_table() {
    const CASES: &[(&str, &str)] = &[
        (
            "D16j: sing-mux via the legacy `mux:` alias (default h2mux)",
            "    mux:\n      enabled: true\n",
        ),
        (
            "D16j2: the canonical mihomo `smux:` key",
            "    smux:\n      enabled: true\n",
        ),
        (
            "D16k: `protocol: muxcool` (VMess CommandMux 0x03)",
            "    mux:\n      enabled: true\n      protocol: muxcool\n",
        ),
    ];

    let mut failures: Vec<String> = Vec::new();
    for (label, mux_block) in CASES {
        let yaml = format!(
            "proxies:\n  - name: m\n    type: vmess\n    server: example.com\n    \
             port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    \
             cipher: auto\n{mux_block}"
        );
        let (result, lines) = with_warn_capture_async(load_config_from_str(&yaml)).await;
        match result {
            Err(e) => failures.push(format!("{label}: config must load, got error: {e}")),
            Ok(config) => {
                if !config.proxies.get("m").is_some_and(|p| p.alive()) {
                    failures.push(format!("{label}: vmess proxy must be kept; {lines:?}"));
                }
                let mux_warns = lines
                    .iter()
                    .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
                    .count();
                if mux_warns != 0 {
                    failures.push(format!(
                        "{label}: implemented, no mux warn expected, got {mux_warns}; {lines:?}"
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "vmess mux cases failed:\n{}",
        failures.join("\n")
    );
}

/// No-mux builds: an enabled `mux:` block must warn loudly instead of
/// being silently ignored.
#[cfg(not(feature = "mux"))]
#[tokio::test]
async fn parse_vless_mux_enabled_without_feature_warns() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("mux config must still load without the feature");
    let warns = lines
        .iter()
        .filter(|l| l.contains("compiled without the `mux` feature"))
        .count();
    assert!(warns >= 1, "expected a no-mux warn; {lines:?}");
}

/// D16f: `only-tcp: true` → accepted (UDP stays on the plain proxy path).
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_only_tcp_accepted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
      only-tcp: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("only-tcp mux must load");
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(mux_warns, 0, "no warn expected; captured lines: {lines:?}");
}

/// D16g: `statistic` still warns as unimplemented; `brutal-opts` is now
/// implemented — parsed into the mux options, so the old ignore warn is
/// gone. Off Linux the enabled form earns the platform advisory instead.
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_statistic_warns_and_brutal_opts_is_supported() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
      statistic: true
      brutal-opts:
        enabled: true
        up: 100
        down: 100
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("unsupported mux fields must not be a hard error");
    // The config may be parsed more than once during load; assert each
    // unsupported field warned at least once.
    let statistic = lines
        .iter()
        .filter(|l| l.contains("mux option 'statistic'"))
        .count();
    assert!(statistic >= 1, "expected the statistic warn; {lines:?}");
    let ignored = lines
        .iter()
        .filter(|l| l.contains("brutal-opts") && l.contains("not supported"))
        .count();
    assert_eq!(
        ignored, 0,
        "brutal-opts is implemented — the ignore warn must be gone; {lines:?}"
    );
    #[cfg(not(all(target_os = "linux", not(target_env = "ohos"))))]
    assert!(
        lines
            .iter()
            .any(|l| l.contains("brutal-opts") && l.contains("Linux")),
        "non-Linux must advise that the socket rate cap is skipped; {lines:?}"
    );
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    assert!(
        !lines.iter().any(|l| l.contains("brutal-opts")),
        "Linux is fully supported — no brutal-opts advisory; {lines:?}"
    );
}

/// D16g companion: the canonical `smux:` spelling warns the same way —
/// `mux_config_block` routes both keys through one warn path.
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_smux_statistic_warns_and_ignores() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    smux:
      enabled: true
      statistic: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("`statistic` must warn, not error");
    assert!(
        lines.iter().any(|l| l.contains("mux option 'statistic'")),
        "expected the statistic warn under the canonical `smux:` key; {lines:?}"
    );
}

/// D16c: explicit `protocol: yamux` → accepted without warn.
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_yamux_accepted() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: true
      protocol: yamux
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("yamux mux must load");
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(
        mux_warns, 0,
        "yamux is implemented: no warn expected; captured lines: {lines:?}"
    );
}

/// D16l (issue #495 item 11): `padding: true` is a sing-mux session layer —
/// accepted on smux without a warn, but a hard error on `protocol: muxcool`,
/// which has no padding and would silently go out unpadded (Class A per
/// ADR-0002).
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_padding_is_sing_mux_only() {
    let yaml = r#"
proxies:
  - name: padded
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    smux:
      enabled: true
      protocol: smux
      padding: true
  - name: padded-muxcool
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    smux:
      enabled: true
      protocol: muxcool
      padding: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    let config = result.expect("an invalid proxy must not fail the whole config");
    assert!(
        config.proxies.get("padded").is_some_and(|p| p.alive()),
        "smux + padding must load; {lines:?}"
    );
    assert!(
        !config
            .proxies
            .get("padded-muxcool")
            .is_some_and(|p| p.alive()),
        "muxcool + padding node must be skipped"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("'padding' is sing-mux only")),
        "expected a padding/muxcool error; {lines:?}"
    );
    let stray: Vec<_> = lines
        .iter()
        .filter(|l| {
            l.contains("WARN") && l.to_lowercase().contains("mux") && !l.contains("padded-muxcool")
        })
        .collect();
    assert!(stray.is_empty(), "smux + padding must not warn; {stray:?}");
}

/// D16d: `mux: { enabled: false }` → plain VLESS, no mux, no warn.
#[cfg(feature = "mux")]
#[tokio::test]
async fn parse_vless_mux_disabled_loads_plain() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    mux:
      enabled: false
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("mux disabled must load");
    let mux_warns = lines
        .iter()
        .filter(|l| l.contains("WARN") && l.to_lowercase().contains("mux"))
        .count();
    assert_eq!(
        mux_warns, 0,
        "no mux warn expected; captured lines: {lines:?}"
    );
}

// ─── D17: vision + udp: true → warn + loads ──────────────────────────────────

/// D17: `parse_vless_vision_udp_true_warns_once`
///
/// `flow: "xtls-rprx-vision"` + `udp: true` + `tls: true` → parse succeeds;
/// at least one warn mentioning both "UDP" and "Vision" (or lowercase equivalents).
/// Class B per ADR-0002 row #7: Vision is TCP-only; UDP rides a Mux.Cool
/// substream carrying the flow addon (upstream clients' XUDP shape).
/// NOT hard-error: crypto and routing are unchanged on the UDP path.
/// upstream: upstream sends UDP through the flow'd mux stream; we warn once
/// at load because vision UDP takes that mux path rather than the plain
/// `Cmd::Udp` the node configured (and a domain target still falls back).
#[tokio::test]
async fn parse_vless_vision_udp_true_warns_once() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    flow: "xtls-rprx-vision"
    udp: true
"#;
    let (result, lines) = with_warn_capture_async(load_config_from_str(yaml)).await;
    result.expect("vision + udp must not be a hard error");
    let warn_count = lines
        .iter()
        .filter(|l| {
            l.contains("WARN")
                && (l.to_lowercase().contains("udp") || l.to_lowercase().contains("vision"))
        })
        .count();
    assert!(
        warn_count >= 1,
        "at least one WARN about UDP/Vision must be emitted; captured lines: {lines:?}"
    );
}

// ─── D18: UUID dashed and hex-only both accepted ──────────────────────────────

/// D18: `parse_vless_uuid_hex_and_dashed_both_accepted`
///
/// UUID in dashed form and hex-only form both parse without error.
/// guard-rail: accidental rejection of one form would break many real configs.
#[tokio::test]
async fn parse_vless_uuid_hex_and_dashed_both_accepted() {
    // Dashed form (standard)
    let yaml_dashed = r#"
proxies:
  - name: dashed
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
"#;
    // Hex-only form (no dashes)
    let yaml_hex = r#"
proxies:
  - name: hex
    type: vless
    server: example.com
    port: 443
    uuid: b831381d63244d53ad4f8cda48b30811
"#;
    load_config_from_str(yaml_dashed)
        .await
        .expect("dashed UUID must be accepted");
    load_config_from_str(yaml_hex)
        .await
        .expect("hex-only UUID must be accepted");
}

// ─── D19: invalid UUID → proxy skipped ───────────────────────────────────────

/// D19: `parse_vless_uuid_invalid_hard_errors`
///
/// `uuid: "not-a-uuid"` → proxy parse error; proxy absent from config.
/// guard-rail: an invalid UUID would produce a zeroed or garbage auth ID with no diagnostic.
#[tokio::test]
async fn parse_vless_uuid_invalid_hard_errors() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: "not-a-uuid"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with invalid uuid must be skipped"
    );
}

// ─── D20: server > 255 bytes → proxy skipped ─────────────────────────────────

/// D20: `parse_vless_server_domain_over_255_errors`
///
/// `server:` is a 256-char hostname → proxy parse error; proxy absent from config.
/// Class A per ADR-0002: wrong destination, no diagnostic on silent truncate.
/// upstream: `transport/vless/encoding.go` does not enforce this limit.
/// NOT silent truncation — 256-byte domain in ATYP 0x02 wraps to 0 bytes, wrong destination.
#[tokio::test]
async fn parse_vless_server_domain_over_255_errors() {
    let long_server = "a".repeat(256);
    let yaml = format!(
        r#"
proxies:
  - name: v
    type: vless
    server: "{long_server}"
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
"#
    );
    let config = load_config_from_str(&yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config.proxies.get("v").is_some_and(|p| p.alive()),
        "proxy with server > 255 bytes must be skipped (Class A)"
    );
}

#[tokio::test]
async fn parse_vless_overlong_multibyte_server_does_not_panic() {
    let server = format!("{}é{}", "a".repeat(19), "b".repeat(240));
    assert!(server.len() > 255);
    let yaml = format!(
        r#"
proxies:
  - name: v
    type: vless
    server: "{server}"
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
"#
    );
    let config = load_config_from_str(&yaml)
        .await
        .expect("config load must skip the bad node without panicking");
    assert!(!config.proxies.get("v").is_some_and(|p| p.alive()));
}

// ─── XHTTP (SplitHTTP) transport config tests ────────────────────────────────

#[tokio::test]
async fn parse_vless_xhttp_minimal_ok() {
    let yaml = r#"
proxies:
  - name: vless-xhttp
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
"#;
    let config = load_config_from_str(yaml).await.expect("config must parse");
    assert!(config.proxies.get("vless-xhttp").is_some_and(|p| p.alive()));
}

#[tokio::test]
async fn parse_vless_xhttp_full_opts_ok() {
    let yaml = r#"
proxies:
  - name: vless-xhttp-full
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
    xhttp-opts:
      path: /testpath
      host: xhttp.example.com
      mode: stream-one
      no-grpc-header: true
      x-padding-bytes: 200-800
      headers:
        X-Custom: Hello
"#;
    let config = load_config_from_str(yaml).await.expect("config must parse");
    assert!(config
        .proxies
        .get("vless-xhttp-full")
        .is_some_and(|p| p.alive()));
}
#[tokio::test]
async fn parse_vless_xhttp_unsupported_mode_skipped() {
    // An unknown mode hits the generic "unsupported xhttp mode" rejection.
    let yaml = r#"
proxies:
  - name: vless-xhttp-bad-mode
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
    xhttp-opts:
      mode: stream-down
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config
            .proxies
            .get("vless-xhttp-bad-mode")
            .is_some_and(|p| p.alive()),
        "proxy with unsupported xhttp mode must be skipped"
    );
}

#[tokio::test]
async fn parse_vless_xhttp_split_modes_ok() {
    for mode in ["stream-up", "packet-up", "auto"] {
        let yaml = format!(
            r#"
proxies:
  - name: vless-xhttp-split
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
    xhttp-opts:
      mode: {mode}
      sc-max-each-post-bytes: 1000-2000
      sc-min-posts-interval-ms: 10-40
"#
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("{mode}: {e}"));
        assert!(
            config
                .proxies
                .get("vless-xhttp-split")
                .is_some_and(|p| p.alive()),
            "{mode} must load"
        );
    }
}

#[tokio::test]
async fn parse_vless_xhttp_invalid_padding_range_skipped() {
    let yaml = r#"
proxies:
  - name: vless-xhttp-bad-pad
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
    xhttp-opts:
      x-padding-bytes: 900-100
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config
            .proxies
            .get("vless-xhttp-bad-pad")
            .is_some_and(|p| p.alive()),
        "proxy with inverted padding range must be skipped"
    );
}

#[tokio::test]
async fn parse_vless_xhttp_invalid_padding_shape_skipped() {
    let yaml = r#"
proxies:
  - name: vless-xhttp-bad-pad-shape
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
    xhttp-opts:
      x-padding-bytes: [1, 2, 3]
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (warn-and-skip)");
    assert!(
        !config
            .proxies
            .get("vless-xhttp-bad-pad-shape")
            .is_some_and(|p| p.alive()),
        "proxy with invalid padding shape must be skipped"
    );
}

// ─── Compile-gap classification (codex r3) ──────────────────────────────────
//
// A node asking for a compiled-out capability is a build gap — the operator
// cannot repair it by editing the document — while a malformed value stays an
// invalid configuration. `parse_vless` used to flatten both into
// `InvalidConfiguration` through the `String` error type, so the feature
// gates' recompile hints were prefixed `invalid configuration:`, contradicting
// the diagnostic. The class surfaces in the dead placeholder's dial error.

/// Dial the dead placeholder once and return its error text.
#[allow(
    dead_code,
    reason = "only the compile-gap classification tests below use it, and they are feature-gated off in default builds"
)]
async fn placeholder_dial_error(config: &meow_config::Config, name: &str) -> String {
    let proxy = config
        .proxies
        .get(name)
        .unwrap_or_else(|| panic!("{name} must stay bound as a placeholder"));
    assert!(!proxy.alive(), "{name} must be dead");
    proxy
        .dial_tcp(&meow_common::Metadata::default())
        .await
        .err()
        .unwrap_or_else(|| panic!("{name} TCP must fail"))
        .to_string()
}

#[cfg(all(feature = "vless", not(feature = "vless-vision")))]
#[tokio::test]
async fn vision_flow_compile_gap_is_a_build_gap() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    flow: "xtls-rprx-vision"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (placeholder bound)");
    let err = placeholder_dial_error(&config, "v").await;
    assert!(
        err.contains("unavailable in this build"),
        "the vision compile gap must classify as a build gap: {err}"
    );
    assert!(
        !err.contains("invalid configuration"),
        "the recompile hint must not read as a configuration defect: {err}"
    );
    assert!(err.contains("vless-vision"), "{err}");
}

/// The compiled-out classifier must recognize the same encryption grammar
/// the enabled parser accepts: a correctly spelled and well-formed ML-KEM
/// declaration is a build gap, while lookalikes and malformed tails are
/// configuration defects in both build modes.
#[cfg(feature = "vless")]
#[tokio::test]
async fn mlkem_encryption_shape_controls_build_gap_classification() {
    const KEY: &str = "DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW";

    for encryption in ["", "none"] {
        let yaml = format!(
            "proxies:\n  - name: v\n    type: vless\n    server: example.com\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    tls: true\n    encryption: \"{encryption}\"\n"
        );
        let config = load_config_from_str(&yaml)
            .await
            .expect("plain VLESS must load");
        assert!(
            config.proxies.get("v").is_some_and(|p| p.alive()),
            "encryption {encryption:?} must mean plain VLESS"
        );
    }

    let valid_plain = format!("mlkem768x25519plus.native.0rtt.{KEY}");
    let valid_padded_multi_key =
        format!("mlkem768x25519plus.native.0rtt.100-111-1111.75-0-111.{KEY}.{KEY}");
    let cases = vec![
        (valid_plain, true),
        (valid_padded_multi_key, true),
        ("aes-128-gcm".to_string(), false),
        ("mlkem768x25519plus-typo".to_string(), false),
        (format!("mlkem768x25519plus-typo.native.0rtt.{KEY}"), false),
        (format!("MLKEM768X25519PLUS.native.0rtt.{KEY}"), false),
        ("mlkem768x25519plus".to_string(), false),
        (format!("mlkem768x25519plus.invented.0rtt.{KEY}"), false),
        (format!("mlkem768x25519plus.native.2rtt.{KEY}"), false),
        ("mlkem768x25519plus.native.0rtt".to_string(), false),
        (
            format!("mlkem768x25519plus.native.0rtt.{}", "!".repeat(24)),
            false,
        ),
        (
            format!("mlkem768x25519plus.native.0rtt.{}", "A".repeat(28)),
            false,
        ),
        (
            format!("mlkem768x25519plus.native.0rtt.10-20-30.{KEY}"),
            false,
        ),
        (
            format!("mlkem768x25519plus.native.0rtt.100-111-65554.{KEY}"),
            false,
        ),
    ];

    for (encryption, well_formed) in cases {
        let yaml = format!(
            "proxies:\n  - name: v\n    type: vless\n    server: example.com\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    tls: true\n    encryption: \"{encryption}\"\n"
        );
        let config = load_config_from_str(&yaml)
            .await
            .expect("lenient load must bind the outcome");

        #[cfg(feature = "vless-encryption")]
        {
            let proxy = config.proxies.get("v").expect("v must bind");
            if well_formed {
                assert!(
                    proxy.alive(),
                    "well-formed encryption must build with the feature: {encryption}"
                );
            } else {
                let err = placeholder_dial_error(&config, "v").await;
                assert!(
                    err.contains("invalid configuration"),
                    "malformed encryption must stay a configuration defect with the feature: {encryption}: {err}"
                );
                assert!(!err.contains("unavailable in this build"), "{err}");
            }
        }

        #[cfg(not(feature = "vless-encryption"))]
        {
            let err = placeholder_dial_error(&config, "v").await;
            if well_formed {
                assert!(
                    err.contains("unavailable in this build"),
                    "well-formed encryption must classify as a build gap without the feature: {encryption}: {err}"
                );
                assert!(err.contains("vless-encryption"), "{err}");
                assert!(!err.contains("invalid configuration"), "{err}");
            } else {
                assert!(
                    err.contains("invalid configuration"),
                    "malformed encryption must not receive a recompile hint: {encryption}: {err}"
                );
                assert!(!err.contains("unavailable in this build"), "{err}");
            }
        }
    }
}

#[cfg(all(feature = "vless", not(feature = "vless-encryption")))]
#[tokio::test]
async fn mlkem_encryption_compile_gap_is_a_build_gap() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    encryption: mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (placeholder bound)");
    let err = placeholder_dial_error(&config, "v").await;
    assert!(
        err.contains("unavailable in this build"),
        "the encryption compile gap must classify as a build gap: {err}"
    );
    assert!(
        !err.contains("invalid configuration"),
        "the recompile hint must not read as a configuration defect: {err}"
    );
    assert!(err.contains("vless-encryption"), "{err}");
}

#[cfg(all(feature = "vless", not(feature = "vless-encryption")))]
#[tokio::test]
async fn unknown_encryption_format_stays_invalid_configuration() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    encryption: aes-128-gcm
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (placeholder bound)");
    let err = placeholder_dial_error(&config, "v").await;
    assert!(
        err.contains("invalid configuration"),
        "an unrecognized encryption format is a configuration defect, not a build gap: {err}"
    );
    assert!(!err.contains("unavailable in this build"), "{err}");
}

#[cfg(all(feature = "vless", not(feature = "vless-vision")))]
#[tokio::test]
async fn unknown_flow_stays_invalid_configuration() {
    let yaml = r#"
proxies:
  - name: v
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    flow: "xtls-rprx-invented"
"#;
    let config = load_config_from_str(yaml)
        .await
        .expect("config load must succeed (placeholder bound)");
    let err = placeholder_dial_error(&config, "v").await;
    assert!(
        err.contains("invalid configuration"),
        "an unknown flow is a configuration defect, not a build gap: {err}"
    );
    assert!(!err.contains("unavailable in this build"), "{err}");
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn parse_vless_ws_headers_case_insensitive_host_and_extra_headers() {
    let yaml = r#"
proxies:
  - name: vless-ws-headers
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    servername: cdn.example.org
    network: ws
    ws-opts:
      path: /ws
      headers:
        host: edge.example.org
        X-Auth-Token: secret-token
  - name: vless-ws-bad-header
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Upgrade: websocket
"#;
    let config = load_config_from_str(yaml).await.expect("config must load");
    assert!(
        config
            .proxies
            .get("vless-ws-headers")
            .is_some_and(|p| p.alive()),
        "valid VLESS ws-opts with lowercase host and extra headers must parse"
    );
    assert!(
        !config
            .proxies
            .get("vless-ws-bad-header")
            .is_some_and(|p| p.alive()),
        "reserved WebSocket header override must be rejected"
    );
}

#[tokio::test]
async fn parse_vless_xhttp_h2_alpn_accepted() {
    for (alpn_line, tls_line, expected_name) in [
        ("", "tls: false", "h2c"),
        ("", "tls: true", "h2-default"),
        ("alpn: [h2]", "tls: true", "h2-tls"),
        ("alpn: [h2, http/1.1]", "tls: true", "mixed-narrowed-to-h2"),
    ] {
        let yaml = format!(
            "proxies:\n  - name: {expected_name}\n    type: vless\n    server: 127.0.0.1\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    network: xhttp\n    {tls_line}\n    {alpn_line}\n    xhttp-opts:\n      path: /x\n"
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("{expected_name}: {e}"));
        assert!(
            config.proxies.get(expected_name).is_some_and(|p| p.alive()),
            "{expected_name} must load"
        );
    }
}

#[cfg(feature = "xhttp-h3")]
#[tokio::test]
async fn parse_vless_xhttp_h3_alpn_loads() {
    let yaml = "proxies:
  - name: vless-h3
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: xhttp
    tls: true
    alpn: [h3]
    xhttp-opts:
      path: /x
      mode: packet-up
";
    let config = load_config_from_str(yaml).await.expect("h3 config loads");
    assert!(config.proxies.get("vless-h3").is_some_and(|p| p.alive()));
    let yaml = yaml.replace("tls: true", "tls: true\n    client-fingerprint: chrome");
    let config = load_config_from_str(&yaml).await.unwrap();
    let proxy = config.proxies.get("vless-h3").expect("H3 proxy");
    assert!(proxy.alive());
    assert!(proxy.client_fingerprint().is_none());
}

#[cfg(feature = "xhttp-h3")]
#[tokio::test]
async fn parse_vless_xhttp_h3_rejects_unsupported_policies() {
    let cases = [
        (
            "certificate-pin",
            "    tls: true\n    alpn: [h3]\n    fingerprint: abcd\n",
        ),
        (
            "malformed-ech",
            "    tls: true\n    alpn: [h3]\n    servername: example.com\n    ech-opts:\n      enable: true\n      config: AAH/\n",
        ),
        (
            "mixed-alpn",
            "    tls: true\n    alpn: [h3, h2]\n",
        ),
        (
            "reality-alpn",
            "    tls: true\n    alpn: [h3]\n    client-fingerprint: chrome\n    reality-opts:\n      public-key: sBmK1B0x7n2xg7gxH2h0XG5Yf1Q8a1f3c4bF5s6d7e8\n      short-id: abcd1234\n",
        ),
    ];
    for (name, extra) in cases {
        let yaml = format!(
            "proxies:\n  - name: bad-{name}\n    type: vless\n    server: 127.0.0.1\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    network: xhttp\n{extra}"
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("{name}: load failed: {e}"));
        assert!(
            !config
                .proxies
                .get(format!("bad-{name}").as_str())
                .is_some_and(|proxy| proxy.alive()),
            "{name} must be rejected and the proxy not load"
        );
    }
}

#[cfg(not(feature = "xhttp-h3"))]
#[tokio::test]
async fn parse_vless_xhttp_h3_requires_feature() {
    let yaml = "proxies:
  - name: vless-h3
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: xhttp
    tls: true
    alpn: [h3]
";
    let config = load_config_from_str(yaml).await.expect("load succeeds");
    assert!(!config
        .proxies
        .get("vless-h3")
        .is_some_and(|proxy| proxy.alive()));
}

#[tokio::test]
async fn parse_vless_xhttp_unsupported_alpn_is_rejected() {
    for (label, alpn) in [
        ("h3-mixed", "[h3, h2]"),
        ("http1", "[http/1.1]"),
        ("unknown", "[http/2]"),
    ] {
        let yaml = format!(
            "proxies:
  - name: vless-bad-alpn
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: xhttp
    tls: true
    alpn: {alpn}
"
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("{label}: load failed: {e}"));
        assert!(
            !config
                .proxies
                .get("vless-bad-alpn")
                .is_some_and(|proxy| proxy.alive()),
            "{label} must be rejected at config load"
        );
    }
}

#[tokio::test]
async fn parse_vless_xhttp_rejects_malformed_alpn_and_invalid_xhttp_config() {
    let base = "proxies:\n  - name: bad\n    type: vless\n    server: 127.0.0.1\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    network: xhttp\n";
    for (label, extra) in [
        ("alpn-string", "    tls: true\n    alpn: h3\n"),
        ("alpn-nonstring", "    tls: true\n    alpn: [h3, 42]\n"),
        ("alpn-empty-entry", "    tls: true\n    alpn: ['', h3]\n"),
        ("path-no-slash", "    xhttp-opts:\n      path: no-slash\n"),
        (
            "host-invalid",
            "    xhttp-opts:\n      host: 'user@example.com'\n",
        ),
        (
            "header-framing",
            "    xhttp-opts:\n      headers:\n        Connection: close\n",
        ),
        (
            "alias-conflict",
            "    xhttp-opts:\n      no-grpc-header: false\n      noGRPCHeader: true\n",
        ),
        ("h3-without-tls", "    tls: false\n    alpn: [h3]\n"),
    ] {
        let config = load_config_from_str(&format!("{base}{extra}"))
            .await
            .unwrap_or_else(|e| panic!("{label}: load failed: {e}"));
        assert!(
            !config.proxies.get("bad").is_some_and(|proxy| proxy.alive()),
            "{label} must be rejected at config load"
        );
    }
}

#[tokio::test]
async fn parse_vless_non_xhttp_malformed_alpn_remains_lenient() {
    for alpn in ["alpn: h3", "alpn: [h2, 42]"] {
        let yaml = format!(
            "proxies:
  - name: vless-ws-alpn
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    network: ws
    tls: true
    {alpn}
"
        );
        let config = load_config_from_str(&yaml)
            .await
            .unwrap_or_else(|e| panic!("{alpn}: {e}"));
        assert!(
            config
                .proxies
                .get("vless-ws-alpn")
                .is_some_and(|p| p.alive()),
            "{alpn}: non-XHTTP VLESS keeps the previous lenient ALPN parsing"
        );
    }
}
