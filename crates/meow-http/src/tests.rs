use super::*;
use boring::asn1::Asn1Time;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkcs12::Pkcs12;
use boring::pkey::PKey;
use boring::x509::extension::BasicConstraints;
use boring::x509::{X509Name, X509};
use std::time::SystemTime;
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
    let rules = policy("[MITM]\nhostname = old.test\nhostname = *.test\nhostname = %INSERT% ,-skip.test, ,other.com:0,\nhostname = %APPEND% app.test:8443, -app.test,")
        .unwrap().compile().unwrap();
    assert!(rules.matches("App.Test", 443));
    assert!(rules.matches("app.test", 8443));
    assert!(rules.matches("other.com", 9443));
    assert!(rules.matches("other.com.", 9443));
    assert!(!rules.matches("skip.test", 443));
    assert!(!rules.matches("skip.test.", 443));
    assert!(!rules.matches("app.test..", 443));
    assert!(!rules.matches("test", 443));
    assert!(!rules.matches("app.test", 9443));
    assert!(!rules.matches("app.test.attacker", 443));
    assert!(!rules.matches("127.0.0.1", 443));
}

#[test]
fn host_comparison_preserves_nondefault_ports() {
    assert!(same_https_authority("Unit.test.", "unit.test"));
    assert!(same_https_authority("Unit.test.:8443", "unit.test:8443"));
    for host in [
        "unit.test",
        "unit.test.:443",
        "unit.test:8443.",
        "unit.test:8443:443",
        "user@unit.test:8443",
    ] {
        assert!(!same_https_authority(host, "unit.test:8443"), "{host}");
    }
}

#[test]
fn upstream_connection_lifetime_survives_hop_header_removal() {
    for (version, options, close) in [
        (Version::HTTP_11, &[][..], false),
        (Version::HTTP_10, &[][..], true),
        (Version::HTTP_10, &["Keep-Alive"][..], false),
        (Version::HTTP_11, &["X-Hop, Close", "keep-alive"][..], true),
        (Version::HTTP_10, &["keep-alive", "close"][..], true),
    ] {
        let mut headers = HeaderMap::new();
        for option in options {
            headers.append(header::CONNECTION, HeaderValue::from_static(option));
        }
        assert_eq!(strip_hop_headers(version, &mut headers).unwrap(), close);
        assert!(headers.is_empty());
    }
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
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    cert.set_not_before(&Asn1Time::from_unix((now - 3600).try_into().unwrap()).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::from_unix((now + 3600).try_into().unwrap()).unwrap())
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
async fn cached_leaf_uses_canonical_host_and_stays_within_ca_validity() {
    let (archive, pem) = identity("short-lived root");
    let ca = X509::from_pem(&pem).unwrap();
    let authority = Arc::new(Authority::import(&archive, "test", None).unwrap());
    let first = authority.acceptor("Unit.TEST.").await.unwrap();
    let second = authority.acceptor("unit.test").await.unwrap();
    let leaf = first.context().certificate().unwrap();
    assert_eq!(
        leaf.to_der().unwrap(),
        second.context().certificate().unwrap().to_der().unwrap()
    );
    assert_eq!(leaf.not_before(), ca.not_before());
    assert_eq!(leaf.not_after(), ca.not_after());
}

pub(super) async fn open_session(
    configure: impl FnOnce(&mut PolicyBuilder),
) -> (
    Arc<Processor>,
    tokio::task::JoinHandle<io::Result<()>>,
    impl ClientStream,
    impl ClientStream,
) {
    let (archive, signing_ca) = identity("client trust");
    let (origin_archive, origin_ca) = identity("origin trust");
    let origin = Arc::new(Authority::import(&origin_archive, "test", None).unwrap());
    let acceptor = origin.acceptor("example.org").await.unwrap();
    let mut builder = policy("[MITM]\nhostname = example.org").unwrap();
    configure(&mut builder);
    let handler = Arc::new(Processor {
        authority: Arc::new(Authority::import(&archive, "test", Some(&origin_ca)).unwrap()),
        policy: builder.compile().unwrap(),
        slots: Semaphore::new(1),
    });
    let (mut inbound, client) = tokio::io::duplex(8192);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let processor = Arc::clone(&handler);
    let task = tokio::spawn(async move {
        processor
            .serve("example.org", 443, &mut inbound, Box::new(remote))
            .await
    });
    let mut tls = TlsConfig::new("example.org");
    tls.additional_roots
        .push(X509::from_pem(&signing_ca).unwrap().to_der().unwrap());
    let client = TlsLayer::new(&tls)
        .unwrap()
        .connect_typed(client)
        .await
        .map_err(ConnectTypedError::into_transport)
        .unwrap();
    let server = tokio_boring::accept(&acceptor, socket).await.unwrap();
    (handler, task, client, server)
}

#[tokio::test]
async fn cancellation_while_waiting_for_tls_slot_is_not_an_error() {
    let (handler, task, _client, _server) = open_session(|_| {}).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut inbound, _peer) = tokio::io::duplex(128);
    let result = tokio::time::timeout(
        Duration::from_millis(10),
        handler.serve("example.org", 443, &mut inbound, Box::new(remote)),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(
        handler.recent_events().last().unwrap()["result"],
        "cancelled"
    );
    task.abort();
}

#[tokio::test]
async fn idle_keep_alive_releases_the_https_slot() {
    let (handler, task, mut client, mut server) = open_session(|_| {}).await;
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
        .await
        .unwrap();
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(server.read_u8().await.unwrap());
    }
    server
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\nok") {
        response.push(client.read_u8().await.unwrap());
    }
    // Keep both TLS peers open. A queued session must get the slot before
    // its admission deadline, even if neither peer sends another byte.
    assert_eq!(handler.slots.available_permits(), 0);
    tokio::time::pause();
    let _permit = tokio::time::timeout(HANDSHAKE_TIMEOUT, handler.slots.acquire())
        .await
        .unwrap()
        .unwrap();
    let err = task.await.unwrap().unwrap_err();
    assert!(err.to_string().contains("timeout"), "{err}");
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
        let run = handler.serve("unit.test.", 443, &mut inbound, Box::new(remote));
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
            stream.write_all(b"HTTP/1.1 200 OK\r\nX-Remove: yes\r\nContent-Length: 2\r\nConnection: X-Hop, ClOsE\r\nX-Hop: private\r\n\r\nok").await.unwrap();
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
            stream.write_all(b"POST /probe HTTP/1.1\r\nHost: unit.test.:443\r\nContent-Length: 7\r\n\r\npayload").await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(response.ends_with("\r\n\r\nok"));
            let response = response.to_ascii_lowercase();
            assert!(!response.contains("x-remove"));
            assert!(!response.contains("x-hop"));
            assert!(response.contains("\r\nconnection: close\r\n"));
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
