//! Parse the VLESS `encryption` string into a [`ClientInstance`].
//!
//! Port of mihomo `transport/vless/encryption/factory.go` `NewClient`. The
//! string has the form:
//!
//! ```text
//! mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>…].<KEY>[.<KEY>…]
//! ```
//!
//! where each `KEY` is base64 (raw-url) of a 32-byte X25519 public key or a
//! 1184-byte ML-KEM-768 encapsulation key, and the optional `padding` tokens
//! are the short (`<20` char) dot-separated fragments before the keys.

use super::client::ClientInstance;
use crate::vless::encryption_format::parse_client_encryption_format;

/// Parse a client-side `encryption` value.
///
/// - `""` / `"none"` → `Ok(None)` (no encryption layer).
/// - `mlkem768x25519plus.…` → `Ok(Some(instance))`.
/// - anything else → `Err(_)`.
pub fn parse_client_encryption(encryption: &str) -> Result<Option<ClientInstance>, String> {
    match encryption {
        "" | "none" => return Ok(None),
        _ => {}
    }

    let Some(parsed) = parse_client_encryption_format(encryption)? else {
        return Ok(None);
    };

    let (nfs_keys_bytes, xor_mode, seconds, padding) = parsed;
    let instance = ClientInstance::init(nfs_keys_bytes, xor_mode, seconds, &padding)
        .map_err(|e| format!("failed to use encryption: {e}"))?;
    Ok(Some(instance))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn none_and_empty_return_none() {
        assert!(parse_client_encryption("").unwrap().is_none());
        assert!(parse_client_encryption("none").unwrap().is_none());
    }

    #[test]
    fn rejects_non_mlkem() {
        assert!(parse_client_encryption("aes-128-gcm").is_err());
        assert!(parse_client_encryption("mlkem768x25519plus.bogus.1rtt.KEY").is_err());
    }

    #[test]
    fn parses_sample_config_key() {
        // 32-byte X25519 public key, base64 raw-url (from the issue's config style).
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        let enc = format!("mlkem768x25519plus.native.0rtt.{key}");
        let inst = parse_client_encryption(&enc).unwrap().unwrap();
        assert_eq!(inst.xor_mode(), 0);
        assert_eq!(inst.seconds(), 1);
    }

    #[test]
    fn rejects_wrong_key_length() {
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 40]);
        let enc = format!("mlkem768x25519plus.native.1rtt.{key}");
        assert!(parse_client_encryption(&enc).is_err());
    }

    #[test]
    fn accepts_issue_301_key_with_noncanonical_trailing_bits() {
        // The exact `encryption` value from issue #301: Go's RawURLEncoding
        // decodes this 32-byte key despite non-canonical trailing bits, so we
        // must too.
        let enc = "mlkem768x25519plus.native.0rtt.DA7B2WRj7X2zGFwMelbIbcaoUrpLjzoPpmydYW8NvQW";
        let inst = parse_client_encryption(enc).expect("issue #301 key must parse");
        assert!(inst.is_some());
    }
}
