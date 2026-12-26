use super::*;
use boring::asn1::Asn1Time;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkcs12::Pkcs12;
use boring::pkey::PKey;
use boring::x509::extension::BasicConstraints;
use boring::x509::{X509Name, X509};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn policy(input: &str) -> Result<PolicyBuilder> {
    let module = meow_module::parse(input, &Default::default(), "macos")?;
    let mut policy = PolicyBuilder::default();
    policy.extend(&module.https)?;
    Ok(policy)
}

#[test]
fn first_host_match_respects_exclusions_ports_and_patch_order() {
    let rules = policy("[MITM]\nhostname = old.test\nhostname = *.test\nhostname = %INSERT% -skip.test, other.com:0\nhostname = %APPEND% app.test:8443")
        .unwrap().compile().unwrap();
    assert!(rules.matches("App.Test", 443));
    assert!(rules.matches("app.test", 8443));
    assert!(rules.matches("other.com", 9443));
    assert!(!rules.matches("skip.test", 443));
    assert!(!rules.matches("test", 443));
    assert!(!rules.matches("app.test", 9443));
    assert!(!rules.matches("app.test.attacker", 443));
    assert!(!rules.matches("127.0.0.1", 443));
}

#[test]
fn malformed_or_unsafe_module_changes_fail_admission() {
    for input in [
        "[MITM]\nca-p12 = ignored",
        "[MITM]\nskip-server-cert-verify = true",
        "[MITM]\nhostname = bad:port",
        "[Header Rewrite]\n.* header-add Host override.test",
        "[Header Rewrite]\n.* header-del Transfer-Encoding",
        "[Header Rewrite]\nhttp-response .* header-replace Content-Length 0",
        "[Header Rewrite]\n( header-del x-one",
    ] {
        assert!(
            policy(input).and_then(PolicyBuilder::compile).is_err(),
            "{input}"
        );
    }
}

fn identity(name: &str) -> (Vec<u8>, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509Name::builder().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let name = subject.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = cert.build();
    let p12 = Pkcs12::builder()
        .build("test", "root", &key, &cert)
        .unwrap();
    (p12.to_der().unwrap(), cert.to_pem().unwrap())
}

#[tokio::test]
async fn independent_tls_sessions_verify_upstream_and_rewrite_streamed_http() {
    let (archive, signing_ca) = identity("client trust");
    let (server_archive, origin_ca) = identity("origin trust");
    assert!(Authority::import(&archive, "wrong", None).is_err());
    assert!(Authority::import(&archive, "test", Some(&signing_ca)).is_err());
    let origin = Arc::new(Authority::import(&server_archive, "test", None).unwrap());
    let acceptor = origin.acceptor("unit.test").await.unwrap();
    for trusted in [true, false] {
        let authority =
            Authority::import(&archive, "test", trusted.then_some(origin_ca.as_slice())).unwrap();
        let handler = policy("[MITM]\nhostname = unit.test\n[Header Rewrite]\nhttp-request /probe header-add X-Meow yes\nhttp-response /probe header-del X-Remove")
            .unwrap().build(Arc::new(authority)).unwrap().unwrap();
        let (mut inbound, client) = tokio::io::duplex(8192);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let run = handler.serve("unit.test", 443, &mut inbound, Box::new(remote));
        let server = async {
            let result = tokio_boring::accept(&acceptor, socket).await;
            if !trusted {
                assert!(result.is_err());
                return;
            }
            let mut stream = result.unwrap();
            let mut bytes = Vec::new();
            while !bytes.ends_with(b"payload") {
                bytes.push(stream.read_u8().await.unwrap());
            }
            let text = String::from_utf8(bytes).unwrap().to_ascii_lowercase();
            assert!(text.contains("x-meow: yes\r\n"));
            stream.write_all(b"HTTP/1.1 200 OK\r\nX-Remove: yes\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let user = async {
            let mut tls = TlsConfig::new("unit.test");
            tls.additional_roots
                .push(X509::from_pem(&signing_ca).unwrap().to_der().unwrap());
            let mut stream = TlsLayer::new(&tls)
                .unwrap()
                .connect_typed(client)
                .await
                .map_err(ConnectTypedError::into_transport)
                .unwrap();
            if !trusted {
                return;
            }
            stream.write_all(b"POST /probe HTTP/1.1\r\nHost: unit.test\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload").await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("\r\n\r\nok"));
            assert!(!response.to_ascii_lowercase().contains("x-remove"));
        };
        let (result, (), ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(run, server, user)
        })
        .await
        .unwrap();
        if trusted {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().to_string().contains("upstream TLS"));
        }
    }
}
