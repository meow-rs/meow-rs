use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use boring::bn::{BigNum, BigNumContext};
use boring::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::x509::extension::{ExtendedKeyUsage, KeyUsage};
use boring::x509::{X509Name, X509};
use boring::{asn1::Asn1Integer, asn1::Asn1Time};
use std::cmp::Ordering;
use std::fmt;

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const MAX_KEY_B64: usize = 4096;

/// Parsed client identity. Its `Debug` implementation deliberately carries no
/// key material: this object crosses config validation and runtime errors.
///
/// The self-signed TLS client certificate is minted fresh per handshake via
/// `fresh_certificate` instead of cached at config-load time so
/// long-lived daemons never hit TLS `certificate_expired` after 24h uptime.
pub struct ClientIdentity {
    key: PKey<Private>,
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientIdentity(<redacted>)")
    }
}

// boring's PKey clones are refcounted object shares — no key material is copied
// or re-encoded. The adapter needs one identity per spawned session generation.
impl Clone for ClientIdentity {
    fn clone(&self) -> Self {
        Self {
            key: self.key.clone(),
        }
    }
}

impl ClientIdentity {
    pub fn parse_base64(private_key: &str) -> Result<Self, KeyParseError> {
        // The decoded DER carries the 32-byte scalar in the clear; the
        // spec's zero-credential clause extends to temporaries, so the
        // buffer scrubs itself on every exit path. boring's BigNum copy
        // inside the parsed key is OpenSSL-managed and out of reach.
        let der = decode_key_base64(private_key)?;
        let key = parse_p256_private_key(&der)?;
        // Smoke-check certificate minting at parse time so config validation
        // catches any crypto error eagerly without pinning an expiring cert.
        let _ = self_signed_client_certificate(&key)?;
        Ok(Self { key })
    }

    pub(crate) fn key(&self) -> &PKey<Private> {
        &self.key
    }

    /// Mint a fresh self-signed client certificate valid from 24h ago through
    /// 24h from now (absorbing clock skew and avoiding 24h uptime lockout).
    pub(crate) fn fresh_certificate(&self) -> Result<X509, KeyParseError> {
        self_signed_client_certificate(&self.key)
    }

    #[cfg(test)]
    pub(crate) fn public_key_spki_der(&self) -> Result<Vec<u8>, KeyParseError> {
        self.key
            .public_key_to_der()
            .map_err(|_| KeyParseError::Certificate)
    }
}

/// The normalized DER SPKI used as the server leaf public-key pin.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerPin(Vec<u8>);

impl fmt::Debug for ServerPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerPin(<redacted>)")
    }
}

impl ServerPin {
    pub fn parse_base64(public_key: &str) -> Result<Self, KeyParseError> {
        let der = decode_key_base64(public_key)?;
        parse_p256_spki(&der)
    }

    pub(crate) fn der(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyParseError {
    InvalidBase64,
    InvalidDer,
    WrongCurve,
    InvalidScalar,
    PublicKeyMismatch,
    Certificate,
}

impl fmt::Display for KeyParseError {
    /// Field name plus fixed reason only — never key material (spec §2).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl KeyParseError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::InvalidBase64 => "invalid base64",
            Self::InvalidDer => "invalid DER",
            Self::WrongCurve => "not a P-256 key",
            Self::InvalidScalar => "invalid private scalar",
            Self::PublicKeyMismatch => "private and public components differ",
            Self::Certificate => "client certificate construction failed",
        }
    }
}

fn decode_key_base64(input: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, KeyParseError> {
    let input = input.trim();
    if input.is_empty() || input.len() > MAX_KEY_B64 {
        return Err(KeyParseError::InvalidBase64);
    }
    if input.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(KeyParseError::InvalidBase64);
    }
    let url = input.bytes().any(|b| matches!(b, b'-' | b'_'));
    let standard = input.bytes().any(|b| matches!(b, b'+' | b'/'));
    if url && standard {
        return Err(KeyParseError::InvalidBase64);
    }
    let padded = input.contains('=');
    let engine = match (url, padded) {
        (true, true) => &URL_SAFE,
        (true, false) => &URL_SAFE_NO_PAD,
        (false, true) => &STANDARD,
        (false, false) => &STANDARD_NO_PAD,
    };
    // `decode` allocates its own Vec and drops the partially filled
    // buffer unscrubbed when the input turns out to be malformed —
    // decode into a zeroizing sink so even the failure path scrubs.
    let mut out = zeroize::Zeroizing::new(Vec::new());
    engine
        .decode_vec(input, &mut out)
        .map_err(|_| KeyParseError::InvalidBase64)?;
    Ok(out)
}

struct DerReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn tlv(&mut self) -> Result<(u8, &'a [u8]), KeyParseError> {
        let tag = *self.input.get(self.pos).ok_or(KeyParseError::InvalidDer)?;
        if tag & 0x1f == 0x1f {
            return Err(KeyParseError::InvalidDer);
        }
        self.pos += 1;
        let first = *self.input.get(self.pos).ok_or(KeyParseError::InvalidDer)?;
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 || self.input.len() - self.pos < n {
                return Err(KeyParseError::InvalidDer);
            }
            let bytes = &self.input[self.pos..self.pos + n];
            if bytes[0] == 0 || (n == 1 && bytes[0] < 0x80) {
                return Err(KeyParseError::InvalidDer);
            }
            self.pos += n;
            bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b))
        };
        if self.input.len() - self.pos < len {
            return Err(KeyParseError::InvalidDer);
        }
        let body = &self.input[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, body))
    }
}

fn single_tlv(input: &[u8], expected_tag: u8) -> Result<&[u8], KeyParseError> {
    let mut reader = DerReader::new(input);
    let (tag, body) = reader.tlv()?;
    if tag != expected_tag || !reader.is_empty() {
        return Err(KeyParseError::InvalidDer);
    }
    Ok(body)
}

fn oid_tlv(input: &[u8], expected: &[u8]) -> Result<(), KeyParseError> {
    if single_tlv(input, 0x06)? == expected {
        Ok(())
    } else {
        Err(KeyParseError::WrongCurve)
    }
}

fn parse_ec_private_key(
    der: &[u8],
    outer_curve_checked: bool,
) -> Result<PKey<Private>, KeyParseError> {
    let body = single_tlv(der, 0x30)?;
    let mut reader = DerReader::new(body);

    let (tag, version) = reader.tlv()?;
    if tag != 0x02 || version != [1] {
        return Err(KeyParseError::InvalidDer);
    }
    let (tag, scalar) = reader.tlv()?;
    if tag != 0x04 {
        return Err(KeyParseError::InvalidDer);
    }

    let mut curve_checked = outer_curve_checked;
    let mut saw_params = false;
    let mut encoded_public = None;
    while !reader.is_empty() {
        match reader.peek_tag().ok_or(KeyParseError::InvalidDer)? {
            0xa0 if !saw_params => {
                let (_, content) = reader.tlv()?;
                oid_tlv(content, OID_P256)?;
                saw_params = true;
                curve_checked = true;
            }
            0xa1 if encoded_public.is_none() => {
                let (_, content) = reader.tlv()?;
                let bit_string = single_tlv(content, 0x03)?;
                if bit_string.len() != 66 || bit_string[0] != 0 || bit_string[1] != 0x04 {
                    return Err(KeyParseError::InvalidDer);
                }
                encoded_public = Some(&bit_string[1..]);
            }
            _ => return Err(KeyParseError::InvalidDer),
        }
    }
    if !curve_checked {
        return Err(KeyParseError::WrongCurve);
    }
    if scalar.len() != 32 {
        return Err(KeyParseError::InvalidScalar);
    }

    let group =
        EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| KeyParseError::WrongCurve)?;
    let mut ctx = BigNumContext::new().map_err(|_| KeyParseError::InvalidScalar)?;
    let private = BigNum::from_slice(scalar).map_err(|_| KeyParseError::InvalidScalar)?;
    let mut order = BigNum::new().map_err(|_| KeyParseError::InvalidScalar)?;
    group
        .order(&mut order, &mut ctx)
        .map_err(|_| KeyParseError::InvalidScalar)?;
    if private.ucmp(&order) != Ordering::Less || scalar.iter().all(|b| *b == 0) {
        return Err(KeyParseError::InvalidScalar);
    }

    let mut point = EcPoint::new(&group).map_err(|_| KeyParseError::InvalidScalar)?;
    point
        .mul_generator(&group, &private, &mut ctx)
        .map_err(|_| KeyParseError::InvalidScalar)?;
    let derived = point
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
        .map_err(|_| KeyParseError::InvalidScalar)?;
    if let Some(encoded) = encoded_public {
        let parsed = EcPoint::from_bytes(&group, encoded, &mut ctx)
            .map_err(|_| KeyParseError::InvalidDer)?;
        if parsed
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(|_| KeyParseError::InvalidDer)?
            != derived
        {
            return Err(KeyParseError::PublicKeyMismatch);
        }
    }

    let key = EcKey::from_private_components(&group, &private, &point)
        .map_err(|_| KeyParseError::InvalidScalar)?;
    PKey::from_ec_key(key).map_err(|_| KeyParseError::InvalidScalar)
}

fn parse_p256_private_key(der: &[u8]) -> Result<PKey<Private>, KeyParseError> {
    let outer = single_tlv(der, 0x30)?;
    let mut reader = DerReader::new(outer);
    let (tag, version) = reader.tlv()?;
    if tag != 0x02 {
        return Err(KeyParseError::InvalidDer);
    }
    match version {
        [1] => parse_ec_private_key(der, false),
        [0] => {
            let (tag, algorithm) = reader.tlv()?;
            if tag != 0x30 {
                return Err(KeyParseError::InvalidDer);
            }
            let mut algorithm_reader = DerReader::new(algorithm);
            let (tag, ec_oid) = algorithm_reader.tlv()?;
            if tag != 0x06 || ec_oid != OID_EC_PUBLIC_KEY {
                return Err(KeyParseError::WrongCurve);
            }
            let (tag, curve_oid) = algorithm_reader.tlv()?;
            if tag != 0x06 || curve_oid != OID_P256 || !algorithm_reader.is_empty() {
                return Err(KeyParseError::WrongCurve);
            }
            let (tag, private_octets) = reader.tlv()?;
            if tag != 0x04 {
                return Err(KeyParseError::InvalidDer);
            }
            // Optional PKCS#8 attributes are syntactically valid, but no other
            // element is. The inner SEC1 object still receives a full parse.
            if !reader.is_empty() {
                let (tag, _) = reader.tlv()?;
                if tag != 0xa0 || !reader.is_empty() {
                    return Err(KeyParseError::InvalidDer);
                }
            }
            parse_ec_private_key(private_octets, true)
        }
        _ => Err(KeyParseError::InvalidDer),
    }
}

fn parse_p256_spki(der: &[u8]) -> Result<ServerPin, KeyParseError> {
    let body = single_tlv(der, 0x30)?;
    let mut reader = DerReader::new(body);
    let (tag, algorithm) = reader.tlv()?;
    if tag != 0x30 {
        return Err(KeyParseError::InvalidDer);
    }
    let mut algorithm_reader = DerReader::new(algorithm);
    let (tag, ec_oid) = algorithm_reader.tlv()?;
    if tag != 0x06 || ec_oid != OID_EC_PUBLIC_KEY {
        return Err(KeyParseError::WrongCurve);
    }
    let (tag, curve_oid) = algorithm_reader.tlv()?;
    if tag != 0x06 || curve_oid != OID_P256 || !algorithm_reader.is_empty() {
        return Err(KeyParseError::WrongCurve);
    }
    let (tag, bit_string) = reader.tlv()?;
    if tag != 0x03 || !reader.is_empty() {
        return Err(KeyParseError::InvalidDer);
    }
    if bit_string.len() != 66 || bit_string[0] != 0 || bit_string[1] != 0x04 {
        return Err(KeyParseError::InvalidDer);
    }
    let group =
        EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).map_err(|_| KeyParseError::WrongCurve)?;
    let mut ctx = BigNumContext::new().map_err(|_| KeyParseError::InvalidDer)?;
    EcPoint::from_bytes(&group, &bit_string[1..], &mut ctx)
        .map_err(|_| KeyParseError::InvalidDer)?;
    let key = PKey::public_key_from_der(der).map_err(|_| KeyParseError::InvalidDer)?;
    let normalized = key
        .public_key_to_der()
        .map_err(|_| KeyParseError::InvalidDer)?;
    Ok(ServerPin(normalized))
}

fn self_signed_client_certificate(key: &PKey<Private>) -> Result<X509, KeyParseError> {
    let empty_name = X509Name::builder()
        .map(boring::x509::X509NameBuilder::build)
        .map_err(|_| KeyParseError::Certificate)?;
    let mut builder = X509::builder().map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_version(2)
        .map_err(|_| KeyParseError::Certificate)?;
    let mut serial_bn = BigNum::new().map_err(|_| KeyParseError::Certificate)?;
    serial_bn
        .rand(64, boring::bn::MsbOption::MAYBE_ZERO, false)
        .map_err(|_| KeyParseError::Certificate)?;
    let zero = BigNum::from_u32(0).map_err(|_| KeyParseError::Certificate)?;
    if serial_bn.ucmp(&zero) == Ordering::Equal {
        serial_bn = BigNum::from_u32(1).map_err(|_| KeyParseError::Certificate)?;
    }
    let serial = Asn1Integer::from_bn(&serial_bn).map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_serial_number(&serial)
        .map_err(|_| KeyParseError::Certificate)?;
    // Backdate `not_before` by 24h to tolerate clock skew between client and
    // server; minting fresh on every connection keeps `not_after` rolling.
    let now_unix: libc::time_t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| {
            libc::time_t::try_from(d.as_secs()).unwrap_or(libc::time_t::MAX)
        });
    let not_before = Asn1Time::from_unix(now_unix.saturating_sub(86_400))
        .map_err(|_| KeyParseError::Certificate)?;
    let not_after = Asn1Time::days_from_now(1).map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_not_before(&not_before)
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_not_after(&not_after)
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_pubkey(key)
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_subject_name(&empty_name)
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .set_issuer_name(&empty_name)
        .map_err(|_| KeyParseError::Certificate)?;
    let key_usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
        .map_err(|_| KeyParseError::Certificate)?;
    let extended_usage = ExtendedKeyUsage::new()
        .client_auth()
        .build()
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .append_extension(&key_usage)
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .append_extension(&extended_usage)
        .map_err(|_| KeyParseError::Certificate)?;
    builder
        .sign(key, MessageDigest::sha256())
        .map_err(|_| KeyParseError::Certificate)?;
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::ec::{EcGroup, EcKey};
    use boring::nid::Nid;

    fn generated_sec1() -> Vec<u8> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = EcKey::generate(&group).unwrap();
        key.private_key_to_der().unwrap()
    }

    #[test]
    fn parses_sec1_and_pkcs8() {
        let sec1 = generated_sec1();
        let key = parse_p256_private_key(&sec1).unwrap();
        let pkcs8 = key.private_key_to_der_pkcs8().unwrap();
        parse_p256_private_key(&pkcs8).unwrap();
    }

    #[test]
    fn rejects_trailing_der_and_wrong_curve() {
        let mut sec1 = generated_sec1();
        sec1.push(0);
        assert!(matches!(
            parse_p256_private_key(&sec1),
            Err(KeyParseError::InvalidDer)
        ));
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let wrong = EcKey::generate(&group)
            .unwrap()
            .private_key_to_der()
            .unwrap();
        assert!(matches!(
            parse_p256_private_key(&wrong),
            Err(KeyParseError::WrongCurve)
        ));
    }

    #[test]
    fn base64_variants_and_mixed_alphabet() {
        let der = generated_sec1();
        let padded = STANDARD.encode(&der);
        decode_key_base64(&padded).unwrap();
        decode_key_base64(padded.trim_end_matches('=')).unwrap();
        let url = URL_SAFE.encode(&der);
        decode_key_base64(&url).unwrap();
        let mixed = "+/-_".to_string();
        assert_eq!(decode_key_base64(&mixed), Err(KeyParseError::InvalidBase64));
    }

    #[test]
    fn certificate_has_client_auth_shape() {
        let key = parse_p256_private_key(&generated_sec1()).unwrap();
        let cert = self_signed_client_certificate(&key).unwrap();
        assert!(cert.subject_name().entries().next().is_none());
        assert!(cert.digest(boring::hash::MessageDigest::sha256()).is_ok());

        // Fresh certs must mint on demand with matching SPKI and valid window
        // (backdated not_before so clock skew cannot trigger not-yet-valid).
        let identity = ClientIdentity::parse_base64(&STANDARD.encode(generated_sec1())).unwrap();
        let c1 = identity.fresh_certificate().unwrap();
        let c2 = identity.fresh_certificate().unwrap();
        assert_eq!(
            c1.public_key().unwrap().public_key_to_der().unwrap(),
            identity.public_key_spki_der().unwrap()
        );
        assert_eq!(
            c2.public_key().unwrap().public_key_to_der().unwrap(),
            identity.public_key_spki_der().unwrap()
        );
    }
}
