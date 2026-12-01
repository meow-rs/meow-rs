//! Feature-independent parsing of the VLESS client `encryption` grammar.
//!
//! The crypto implementation is opt-in, but a build without it still has to
//! distinguish "well-formed declaration for a compiled-out feature" from a
//! malformed configuration. Keep the grammar here so both build modes accept
//! and reject exactly the same strings.

use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::{alphabet, Engine};

/// X25519 public key / shared-secret length.
pub(crate) const X25519_LEN: usize = 32;
/// ML-KEM-768 encapsulation-key (public key) length.
pub(crate) const MLKEM768_EK_LEN: usize = 1184;

/// Upper bound on cumulative padding gaps (ms). Lens are capped by the
/// u16-sized record length field (65553); gaps become `Duration` sleeps
/// between the fragmented client-hello writes in `connect`, so an
/// unbounded provider-supplied value would park a dial for up to
/// ~292 My (issue #648). 60 s is beyond any pacing scheme.
const MAX_PADDING_GAP_MS: i64 = 60_000;

/// Parsed padding schedule: alternating length triples and gap triples.
#[derive(Default, Clone)]
pub(crate) struct Padding {
    pub(crate) lens: Vec<[i64; 3]>,
    pub(crate) gaps: Vec<[i64; 3]>,
}

/// `ParsePadding` — parses a `100-111-1111.75-0-111.50-0-3333` style string.
pub(crate) fn parse_padding(padding: &str) -> Result<Padding, String> {
    let mut out = Padding::default();
    if padding.is_empty() {
        return Ok(out);
    }
    let mut max_len: i64 = 0;
    let mut max_gap: i64 = 0;
    for (i, s) in padding.split('.').enumerate() {
        let parts: Vec<&str> = s.split('-').collect();
        if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
            return Err(format!("invalid padding length/gap parameter: {s}"));
        }
        let mut y = [0i64; 3];
        for (k, p) in parts.iter().take(3).enumerate() {
            y[k] = p
                .parse::<i64>()
                .map_err(|_| format!("invalid padding number: {p}"))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err("first padding length must not be smaller than 35".into());
        }
        // Reject negative range endpoints — a negative contribution would
        // launder the length cap below, and `rand_between`/`Duration`
        // conversion of a negative endpoint yields a giant `usize`/`u64`
        // (issue #648). The `i64` sums use `checked_add` so two huge
        // endpoints can't wrap `max_len` back under the cap either.
        if y[1] < 0 || y[2] < 0 {
            return Err(format!("negative padding range in: {s}"));
        }
        if i % 2 == 0 {
            out.lens.push(y);
            max_len = max_len
                .checked_add(y[1].max(y[2]))
                .ok_or_else(|| "total padding length overflow".to_string())?;
        } else {
            out.gaps.push(y);
            max_gap = max_gap
                .checked_add(y[1].max(y[2]))
                .ok_or_else(|| "total padding gap overflow".to_string())?;
        }
    }
    if max_len > 18 + 65535 {
        return Err("total padding length must not be larger than 65553".into());
    }
    if max_gap > MAX_PADDING_GAP_MS {
        return Err(format!(
            "total padding gap must not be larger than {MAX_PADDING_GAP_MS} ms"
        ));
    }
    Ok(out)
}

/// Raw-URL base64 decoder matching Go's `base64.RawURLEncoding.DecodeString`,
/// which mihomo/Xray use for the key tokens. Crucially, Go's default decoder is
/// lenient about a final symbol's unused trailing bits; the `base64` crate's
/// `URL_SAFE_NO_PAD` is strict and would reject otherwise-valid 32-byte keys
/// (e.g. the exact key in issue #301). Allow trailing bits to interoperate.
fn key_decoder() -> GeneralPurpose {
    GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    )
}

pub(crate) type ClientEncryptionFormat = (Vec<Vec<u8>>, u32, u32, String);

pub(crate) fn parse_client_encryption_format(
    encryption: &str,
) -> Result<Option<ClientEncryptionFormat>, String> {
    match encryption {
        "" | "none" => return Ok(None),
        _ => {}
    }

    let s: Vec<&str> = encryption.split('.').collect();
    if s.len() < 4 || s[0] != "mlkem768x25519plus" {
        return Err(format!("invalid vless encryption value: {encryption}"));
    }

    let xor_mode = match s[1] {
        "native" => 0u32,
        "xorpub" => 1,
        "random" => 2,
        _ => return Err(format!("invalid vless encryption value: {encryption}")),
    };
    let seconds = match s[2] {
        "1rtt" => 0u32,
        "0rtt" => 1,
        _ => return Err(format!("invalid vless encryption value: {encryption}")),
    };

    let mut nfs_keys_bytes: Vec<Vec<u8>> = Vec::new();
    let mut paddings: Vec<&str> = Vec::new();
    for r in &s[3..] {
        // Short tokens are padding parameters; long tokens are base64 keys.
        if r.len() < 20 {
            paddings.push(r);
            continue;
        }
        let b = key_decoder()
            .decode(r)
            .map_err(|_| format!("invalid vless encryption value: {encryption}"))?;
        if b.len() != X25519_LEN && b.len() != MLKEM768_EK_LEN {
            return Err(format!("invalid vless encryption value: {encryption}"));
        }
        nfs_keys_bytes.push(b);
    }
    if nfs_keys_bytes.is_empty() {
        return Err(format!("invalid vless encryption value: {encryption}"));
    }
    let padding = paddings.join(".");
    parse_padding(&padding).map_err(|e| format!("failed to use encryption: {e}"))?;

    Ok(Some((nfs_keys_bytes, xor_mode, seconds, padding)))
}

/// Validate the client encryption grammar without constructing the crypto
/// client. `Ok(false)` means plain VLESS (`""`/`"none"`).
pub fn validate_client_encryption_format(encryption: &str) -> Result<bool, String> {
    parse_client_encryption_format(encryption).map(|parsed| parsed.is_some())
}
