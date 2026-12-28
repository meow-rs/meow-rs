//! Offline profile operations. Only public certificate data crosses the process boundary.
use crate::{parse_raw_yaml, private_file, resource_cache_dir_for_config_path, safe_path};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkcs12::Pkcs12;
use boring::pkey::PKey;
use boring::rand::rand_bytes;
use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier};
use boring::x509::{X509Name, X509};
use std::fs;
use std::path::Path;
use std::time::SystemTime;
use zeroize::Zeroizing;

/// Resolve a local signing identity without fetching modules or starting the daemon.
pub fn mitm_certificate(config: &str, generate: bool) -> Result<serde_json::Value> {
    let profile = Path::new(config);
    let base = resource_cache_dir_for_config_path(config);
    let bytes = fs::read(profile).context("reading MITM profile")?;
    let yaml = crate::persist::decode_config_utf8(config, &bytes)?;
    let (mitm, updated) = match parse_raw_yaml(yaml).map(|raw| raw.mitm) {
        Ok(Some(mitm)) => (mitm, None),
        _ if generate => add_identity(yaml, bytes.len() != yaml.len())?,
        Ok(_) => anyhow::bail!("profile has no MITM CA, run mitm generate first"),
        Err(_) => anyhow::bail!(
            "check the profile with meow -t or use mitm generate to add missing CA paths"
        ),
    };
    let resolve =
        |path: &Path| safe_path::resolve_contained(&base, path).map_err(anyhow::Error::msg);
    let archive = resolve(&mitm.ca_p12_file)?;
    let secret = resolve(&mitm.ca_passphrase_file)?;
    let present = (archive.try_exists()?, secret.try_exists()?);
    ensure!(
        present.0 == present.1,
        "incomplete MITM identity, restore the missing CA or passphrase file"
    );
    let generated = !present.0;
    let authority = if generated {
        ensure!(generate, "missing MITM files, run mitm generate first");
        let mut random = Zeroizing::new([0u8; 32]);
        rand_bytes(random.as_mut())?;
        let passphrase = Zeroizing::new(URL_SAFE_NO_PAD.encode(random.as_slice()));
        let pkcs12 = Zeroizing::new(create_archive(&passphrase)?);
        let archive_file =
            private_file::create_private(&archive, &pkcs12).context("creating ca-p12-file")?;
        let secret_file = private_file::create_private(&secret, passphrase.as_bytes())
            .context("creating ca-passphrase-file")?;
        // Exercise the same importer and upstream-CA checks as startup before committing.
        let authority = mitm.load(Some(&base))?;
        if let Some(edited) = updated {
            private_file::save_config_if_unchanged(profile, &bytes, &edited)?;
        }
        archive_file.keep();
        secret_file.keep();
        authority
    } else {
        ensure!(
            updated.is_none(),
            "generated identity path already exists, retry"
        );
        mitm.load(Some(&base))?
    };
    let cert = authority.certificate();
    let sha256 = crate::sha256_bytes(&cert.to_der()?)
        .map(|b| format!("{b:02x}"))
        .concat();
    Ok(serde_json::json!({
        "generated": generated,
        "sha256": sha256,
        "self_signed": cert.issued(cert).is_ok() && cert.verify(cert.public_key()?.as_ref())?,
        "pem": String::from_utf8(cert.to_pem()?)?,
    }))
}

// Insert only the paths. Serializing a RawConfig would lose comments, anchors,
// unknown fields and original scalar spellings.
fn add_identity(yaml: &str, bom: bool) -> Result<(super::Mitm, Option<String>)> {
    use serde_saphyr::Spanned;
    use std::collections::BTreeMap;
    type Profile = Spanned<BTreeMap<String, Spanned<serde_json::Value>>>;
    let doc: Profile = meow_common::yaml::run_on_parse_stack(yaml, |text| {
        serde_saphyr::from_str_with_options(text, crate::yaml_options())
    })?
    .map_err(|_| anyhow::anyhow!("expected a YAML profile, check with meow -t"))?;
    let name = if doc.value.contains_key("surge-mitm") {
        "surge-mitm"
    } else {
        "mitm"
    };
    let loc = doc.value.get(name).map_or(doc.referenced, |s| s.referenced);
    let mut expected = doc
        .value
        .into_iter()
        .map(|(key, value)| (key, value.value))
        .collect::<serde_json::Map<_, _>>();
    let mut id = [0; 8];
    rand_bytes(&mut id)?;
    let stem = format!("private/meow-{}", id.map(|b| format!("{b:02x}")).concat());
    let p12 = format!("{stem}.p12");
    let pass = format!("{stem}.pass");
    let mut edited = insert_paths(yaml, loc, expected.get(name), &p12, &pass)?;
    let section = expected.entry(name).or_insert(serde_json::Value::Null);
    ensure!(
        section.is_null() || section.is_object(),
        "expected a MITM mapping"
    );
    ensure!(
        section.get("ca-p12-file").is_none() && section.get("ca-passphrase-file").is_none(),
        "check both CA paths in the MITM profile"
    );
    section["ca-p12-file"] = p12.into();
    section["ca-passphrase-file"] = pass.into();
    ensure!(
        crate::parse_yaml_value(&edited).ok() == Some(expected.into()),
        "cannot safely add CA paths to this profile"
    );
    let mitm = parse_raw_yaml(&edited)
        .ok()
        .and_then(|raw| raw.mitm)
        .context("cannot generate MITM identity for an invalid profile")?;
    if bom {
        edited.insert(0, '\u{feff}');
    }
    Ok((mitm, Some(edited)))
}

// The parser locates the opening brace, first block key or null token.
// Verify the resulting document above before any files are created.
fn insert_paths(
    yaml: &str,
    loc: serde_saphyr::Location,
    section: Option<&serde_json::Value>,
    p12: &str,
    pass: &str,
) -> Result<String> {
    let span = loc.span();
    let start = usize::try_from(span.byte_offset().context("missing YAML position")?)?;
    let rest = yaml.get(start..).context("invalid YAML position")?;
    let mut edited = yaml.to_owned();
    let fields = format!("\"ca-p12-file\":\"{p12}\",\"ca-passphrase-file\":\"{pass}\"");
    if section.is_some_and(serde_json::Value::is_null) {
        if rest.starts_with(':') {
            edited.insert_str(start + 1, &format!(" {{{fields}}}"));
        } else {
            let len = usize::try_from(span.byte_len().context("missing YAML length")?)?;
            rest.get(..len).context("invalid YAML length")?;
            edited.replace_range(start..start + len, &format!("{{{fields}}}"));
        }
    } else if let Some(flow) = rest.strip_prefix('{') {
        let entry = if section.is_some() {
            fields
        } else {
            format!("\"mitm\":{{{fields}}}")
        };
        if !flow.trim_start().starts_with('}') {
            edited.insert(start + 1, ',');
        }
        edited.insert_str(start + 1, &entry);
    } else {
        let nl = if yaml.contains("\r\n") { "\r\n" } else { "\n" };
        let pad = yaml[..start].rsplit('\n').next().unwrap_or_default();
        let pad = if pad.trim().is_empty() { pad } else { "" };
        if section.is_some() {
            edited.insert_str(
                start,
                &format!("ca-p12-file: {p12}{nl}{pad}ca-passphrase-file: {pass}{nl}{pad}"),
            );
        } else {
            let end: usize = yaml
                .split_inclusive('\n')
                .take_while(|line| !line.starts_with("..."))
                .map(str::len)
                .sum();
            let separator = if end == 0 || yaml[..end].ends_with('\n') {
                ""
            } else {
                nl
            };
            edited.insert_str(end, &format!(
                "{separator}{pad}mitm:{nl}{pad}  ca-p12-file: {p12}{nl}{pad}  ca-passphrase-file: {pass}{nl}"
            ));
        }
    }
    Ok(edited)
}

fn create_archive(passphrase: &str) -> Result<Vec<u8>> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut serial = BigNum::new()?;
    serial.rand(128, MsbOption::ONE, false)?;
    let mut subject = X509Name::builder()?;
    let name = format!("Meow MITM CA {}", &serial.to_hex_str()?[..12]);
    subject.append_entry_by_text("CN", &name)?;
    let subject = subject.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    cert.set_subject_name(&subject)?;
    cert.set_issuer_name(&subject)?;
    cert.set_pubkey(&key)?;
    let serial = Asn1Integer::from_bn(&serial)?;
    cert.set_serial_number(&serial)?;
    // Match the one-day clock-skew margin used by issued certificates.
    let start = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs()
        .saturating_sub(24 * 3600);
    let yesterday = Asn1Time::from_unix(start.try_into()?)?;
    let expiry = Asn1Time::days_from_now(3650)?;
    cert.set_not_before(&yesterday)?;
    cert.set_not_after(&expiry)?;
    let constraints = BasicConstraints::new().critical().ca().pathlen(0).build()?;
    let usage = KeyUsage::new()
        .critical()
        .key_cert_sign()
        .crl_sign()
        .build()?;
    let identifier = SubjectKeyIdentifier::new().build(&cert.x509v3_context(None, None))?;
    cert.append_extension(&constraints)?;
    cert.append_extension(&usage)?;
    cert.append_extension(&identifier)?;
    cert.sign(&key, MessageDigest::sha256())?;
    let archive = Pkcs12::builder().build(passphrase, &name, &key, &cert.build())?;
    Ok(archive.to_der()?)
}
