use anyhow::{ensure, Context, Result};
use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkcs12::Pkcs12;
use boring::pkey::{PKey, Private};
use boring::ssl::{select_next_proto, AlpnError, SslAcceptor, SslMethod, SslVersion};
use boring::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use boring::x509::{X509Name, X509};
use foreign_types::ForeignType;
use lru::LruCache;
use parking_lot::Mutex;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Signing material is local to a profile generation. It never enters the
/// upstream trust store or the serialized module cache.
pub struct Authority {
    cert: X509,
    key: PKey<Private>,
    leaves: Mutex<LruCache<String, (Instant, SslAcceptor)>>,
    pub(crate) upstream_roots: Vec<Vec<u8>>,
}

impl Authority {
    pub fn import(archive: &[u8], passphrase: &str, upstream_pem: Option<&[u8]>) -> Result<Self> {
        let identity = Pkcs12::from_der(archive)?
            .parse2(passphrase)
            .context("cannot open MITM PKCS#12")?;
        let key = identity.pkey.context("missing MITM private key")?;
        let cert = identity.cert.context("missing MITM CA certificate")?;
        ensure!(cert.public_key()?.public_eq(&key), "MITM key mismatch");
        // SAFETY: cert owns a live X509 for the entire call. BoringSSL borrows it.
        ensure!(
            unsafe { boring_sys::X509_check_ca(cert.as_ptr()) } != 0,
            "MITM certificate is not a CA"
        );
        let now = Asn1Time::days_from_now(0)?;
        ensure!(
            cert.not_before() <= now && cert.not_after() > now,
            "MITM CA outside validity period"
        );

        let mut upstream_roots = Vec::new();
        if let Some(pem) = upstream_pem {
            for root in X509::stack_from_pem(pem)? {
                let der = root.to_der()?;
                ensure!(
                    der != cert.to_der()?,
                    "MITM signing CA cannot be an upstream trust anchor"
                );
                upstream_roots.push(der);
            }
            ensure!(
                !upstream_roots.is_empty(),
                "missing upstream CA certificate"
            );
        }
        Ok(Self {
            cert,
            key,
            leaves: Mutex::new(LruCache::new(NonZeroUsize::new(64).unwrap())),
            upstream_roots,
        })
    }

    /// Public signing certificate for the local client trust store.
    pub fn certificate(&self) -> &boring::x509::X509Ref {
        &self.cert
    }

    pub(crate) async fn acceptor(self: &Arc<Self>, host: &str) -> Result<SslAcceptor> {
        let host = super::dns_name(host).to_ascii_lowercase();
        let now = Asn1Time::days_from_now(0)?;
        if let Some((issued, acceptor)) = self.leaves.lock().get(&host) {
            if issued.elapsed() < Duration::from_secs(12 * 3600)
                && acceptor
                    .context()
                    .certificate()
                    .is_some_and(|cert| cert.not_before() <= now && cert.not_after() > now)
            {
                return Ok(acceptor.clone());
            }
        }
        let authority = Arc::clone(self);
        let name = host.clone();
        let leaf = tokio::task::spawn_blocking(move || authority.issue(&name)).await??;
        self.leaves.lock().put(host, (Instant::now(), leaf.clone()));
        Ok(leaf)
    }

    fn issue(&self, host: &str) -> Result<SslAcceptor> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut subject = X509Name::builder()?;
        subject.append_entry_by_text("O", "Meow")?;
        if host.len() <= 64 {
            subject.append_entry_by_text("CN", host)?;
        }
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let mut serial = BigNum::new()?;
        serial.rand(128, MsbOption::ONE, false)?;
        let serial = Asn1Integer::from_bn(&serial)?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(&subject.build())?;
        cert.set_issuer_name(self.cert.subject_name())?;
        cert.set_pubkey(&key)?;
        let now = Asn1Time::days_from_now(0)?;
        let tomorrow = Asn1Time::days_from_now(1)?;
        ensure!(
            self.cert.not_before() <= now && self.cert.not_after() > now,
            "MITM CA outside validity period"
        );
        // Allow for client clock skew within the issuer's validity period.
        let start = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_secs()
            .saturating_sub(24 * 3600);
        let yesterday = Asn1Time::from_unix(start.try_into()?)?;
        cert.set_not_before(if self.cert.not_before() > yesterday {
            self.cert.not_before()
        } else {
            &yesterday
        })?;
        cert.set_not_after(if self.cert.not_after() < tomorrow {
            self.cert.not_after()
        } else {
            &tomorrow
        })?;
        let constraints = BasicConstraints::new().critical().build()?;
        let usage = KeyUsage::new().critical().digital_signature().build()?;
        let extended = ExtendedKeyUsage::new().server_auth().build()?;
        cert.append_extension(&constraints)?;
        cert.append_extension(&usage)?;
        cert.append_extension(&extended)?;
        let san = SubjectAlternativeName::new()
            .dns(host)
            .build(&cert.x509v3_context(Some(&self.cert), None))?;
        cert.append_extension(&san)?;
        cert.sign(&self.key, MessageDigest::sha256())?;

        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        server.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        server.set_certificate(&cert.build())?;
        server.set_private_key(&key)?;
        server.check_private_key()?;
        server.set_alpn_select_callback(|_, client| {
            select_next_proto(b"\x08http/1.1", client).ok_or(AlpnError::ALERT_FATAL)
        });
        Ok(server.build())
    }
}
