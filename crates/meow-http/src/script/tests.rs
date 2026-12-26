use super::*;
use futures_util::stream;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use parking_lot::Mutex;

#[derive(Default)]
struct Memory(Mutex<Option<String>>);

impl Storage for Memory {
    fn read(&self, _: Option<&str>) -> Option<String> {
        self.0.lock().clone()
    }

    fn write(&self, _: Option<&str>, data: Option<&str>) -> bool {
        *self.0.lock() = data.map(str::to_owned);
        true
    }
}

fn add(policy: &mut PolicyBuilder, options: &str, source: &str) -> Result<()> {
    let line = format!(
        "one = type=http-request,pattern=^https:\\/\\/example\\.org/,script-path=a.js,{options}"
    );
    let scripts = meow_module::parse_scripts([line.as_str()], "macos")?;
    policy.add_script(&scripts[0], Arc::from(source), Arc::new(Memory::default()))
}

fn request() -> Request<HttpBody> {
    Request::builder()
        .uri("/abc")
        .header(header::HOST, "example.org")
        .header(header::CONTENT_LENGTH, "3")
        .header("X-Remove", "gone")
        .body(body::full(Bytes::from_static(b"abc")))
        .unwrap()
}

#[tokio::test]
async fn first_script_wins_and_only_mutates_the_routed_origin() {
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "requires-body=true,argument=xyz",
        r#"
        const h = $request.headers;
        delete h["X-Remove"];
        h["X-Script"] = $script.name;
        h["Host"] = "attacker.invalid";
        h["Content-Length"] = "999";
        h["Transfer-Encoding"] = "chunked";
        $done({headers:h, url:$request.url + "?x=1", body:$request.body + $argument});
        $done({abort:true});
    "#,
    )
    .unwrap();
    add(&mut policy, "", "$done({abort:true});").unwrap();
    let mut req = request();
    let mut url = "https://example.org/abc".to_owned();
    policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    assert_eq!(url, "https://example.org/abc?x=1");
    assert_eq!(req.uri(), "/abc?x=1");
    assert_eq!(req.headers()["host"], "example.org");
    assert_eq!(req.headers()["x-script"], "one");
    assert_eq!(req.headers()["content-length"], "6");
    assert!(!req.headers().contains_key("transfer-encoding"));
    assert!(!req.headers().contains_key("x-remove"));
    assert_eq!(
        req.into_body().collect().await.unwrap().to_bytes(),
        "abcxyz"
    );
    let mut other = PolicyBuilder::default();
    add(&mut other, "", "$done({url:'https://other.org/path'});").unwrap();
    assert!(other
        .scripts
        .request(&mut request(), &mut url, "id")
        .await
        .is_err());
}

#[tokio::test]
async fn response_uses_request_id_and_nested_http_callbacks() {
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for method in [Method::GET, Method::POST] {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<hyper::body::Incoming>| async {
                assert_eq!(request.method(), method);
                let reply = if method == Method::GET {
                    "tag"
                } else {
                    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/json");
                    let data = request.into_body().collect().await?.to_bytes();
                    assert_eq!(data, r#"{"value":"tag"}"#);
                    "verified"
                };
                Ok::<_, hyper::Error>(Response::new(body::full(Bytes::from_static(
                    reply.as_bytes(),
                ))))
            });
            http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        }
    });

    let response = format!(
        "reply = type=http-response,pattern=/changed$,script-path=b.js,requires-body=true,argument=http://{address}/"
    );
    let scripts = meow_module::parse_scripts(
        [
            "save = type=http-request,pattern=/abc$,script-path=a.js",
            &response,
        ],
        "macos",
    )
    .unwrap();
    let mut policy = PolicyBuilder::default();
    let storage: Arc<dyn Storage> = Arc::new(Memory::default());
    policy
        .add_script(
            &scripts[0],
            Arc::from(
                r#"
        $persistentStore.write($request.id, "id");
        $done({url: $request.url + "/changed"});
    "#,
            ),
            Arc::clone(&storage),
        )
        .unwrap();
    policy
        .add_script(
            &scripts[1],
            Arc::from(
                r#"
        if (!$request.id || $persistentStore.read("id") !== $request.id) throw Error();
        $httpClient.get($argument, (err, res, value) => {
            if (err || res.status !== 200) throw Error();
            $httpClient.post({url: $argument, body: {value}}, (err, res, data) => {
                if (err) throw Error();
                $done({status: 201, headers: {"X-Result": data}, body: $response.body + data});
            });
        });
    "#,
            ),
            storage,
        )
        .unwrap();

    let scripts = &policy.scripts;
    let mut req = request();
    let mut url = "https://example.org/abc".to_owned();
    let id = scripts.request_id();
    assert!(scripts
        .request(&mut req, &mut url, &id)
        .await
        .unwrap()
        .is_none());
    let hook = scripts.response_hook(&url, &id, &mut req).unwrap();
    assert_eq!(req.headers()[header::ACCEPT_ENCODING], "identity");
    let mut reply = Response::builder()
        .header(header::CONTENT_LENGTH, "3")
        .body(body::full(Bytes::from_static(b"ok:")))
        .unwrap();
    hook.apply(&mut reply).await.unwrap();
    assert_eq!(reply.status(), 201);
    assert_eq!(reply.headers()["x-result"], "verified");
    assert_eq!(reply.headers()[header::CONTENT_LENGTH], "11");
    assert_eq!(
        reply.into_body().collect().await.unwrap().to_bytes(),
        "ok:verified"
    );
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn binary_body_full_headers_notifications_and_promise_completion() {
    let mut policy = PolicyBuilder::default();
    let mut receiver = subscribe_notifications();
    add(&mut policy, "requires-body=1,binary-body-mode=true,full-header-mode=1,max-size=-1", r#"
        if (!($request.body instanceof Uint8Array) || $request.body[1] !== 255) throw Error();
        const keep = $request.headers.filter(h => h.field === "x-duplicate");
        $persistentStore.write({count:keep.length});
        $notification.post("script", "test", $persistentStore.read());
        Promise.resolve().then(() => $done({response:{status:202,headers:keep,body:$request.body.reverse()}}));
    "#).unwrap();
    let mut req = request();
    req.headers_mut()
        .append("x-duplicate", HeaderValue::from_static("a"));
    req.headers_mut()
        .append("x-duplicate", HeaderValue::from_static("b"));
    *req.body_mut() = body::full(Bytes::from_static(&[0, 255, 22]));
    let mut url = "https://example.org/abc".to_owned();
    let response = policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), 202);
    assert_eq!(response.headers().get_all("x-duplicate").iter().count(), 2);
    assert_eq!(
        &response.into_body().collect().await.unwrap().to_bytes()[..],
        &[22, 255, 0]
    );
    assert_eq!(receiver.try_recv().unwrap().body, r#"{"count":2}"#);
}

#[tokio::test]
async fn oversized_stream_replays_every_frame_and_gzip_has_a_decoded_cap() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let parts = [b"ab", b"cd", b"ef"].map(|bytes| Ok(Frame::data(Bytes::from_static(bytes))));
    let mut stream = StreamBody::new(stream::iter(parts)).boxed_unsync();
    assert!(body::read(&mut stream, &HeaderMap::new(), 3, false, true)
        .await
        .unwrap()
        .is_none());
    assert_eq!(stream.collect().await.unwrap().to_bytes(), "abcdef");
    let mut req = request();
    assert!(
        body::read(req.body_mut(), &HeaderMap::new(), 2, false, false)
            .await
            .is_err()
    );

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&[b'a'; 4096]).unwrap();
    let bytes = Bytes::from(encoder.finish().unwrap());
    let mut stream = body::full(bytes.clone());
    let mut fields = HeaderMap::new();
    fields.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    assert!(body::read(&mut stream, &fields, 256, false, true)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        body::read(&mut stream, &fields, 4096, false, true)
            .await
            .unwrap()
            .unwrap()
            .len(),
        4096
    );
    assert_eq!(stream.collect().await.unwrap().to_bytes(), bytes);
}

#[tokio::test]
async fn invalid_sources_are_rejected_and_runaway_scripts_release_workers() {
    let mut policy = PolicyBuilder::default();
    assert!(add(&mut policy, "", "invalid syntax!").is_err());
    assert!(add(&mut policy, "timeout=0", "$done()").is_err());
    add(
        &mut policy,
        "timeout=0.05,requires-body=true",
        "for (;;) {}",
    )
    .unwrap();
    let mut url = "https://example.org/abc".to_owned();
    let mut req = request();
    policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "abc");
    // More invocations than slots distinguish an engine interrupt from
    // merely abandoning the JoinHandle on the async side.
    tokio::time::timeout(Duration::from_secs(5), async {
        for _ in 0..5 {
            policy
                .scripts
                .request(&mut request(), &mut url, "id")
                .await
                .unwrap();
        }
    })
    .await
    .unwrap();
}
