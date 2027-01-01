use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::TlsAcceptor;

pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn self_signed_cert(names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let subject_alt_names: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
    let ck = rcgen::generate_simple_self_signed(subject_alt_names).expect("generate self-signed");
    let cert_der = CertificateDer::from(ck.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    (cert_der, key_der)
}

pub fn build_tls_acceptor(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Arc<TlsAcceptor> {
    install_crypto_provider();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("valid test server cert");
    Arc::new(TlsAcceptor::from(Arc::new(cfg)))
}
