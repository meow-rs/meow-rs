use super::*;

#[path = "client_tests.rs"]
mod client_tests;
#[path = "session_tests.rs"]
mod session_tests;
#[path = "transaction_tests.rs"]
mod transaction_tests;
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
    let scripts = meow_module::parse_scripts([line.as_str()], std::env::consts::OS)?;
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

#[test]
fn script_timeouts_accept_long_http_hooks_and_reject_invalid_limits() {
    let mut policy = PolicyBuilder::default();
    for (options, seconds) in [
        ("", 5.0),
        ("timeout=0.5", 0.5),
        ("timeout=70", 70.0),
        ("timeout=120", 120.0),
    ] {
        add(&mut policy, options, "$done()").unwrap();
        assert_eq!(
            policy.scripts.requests.last().unwrap().timeout,
            Duration::from_secs_f64(seconds)
        );
    }
    for value in ["0", "-1", "1e-12", "NaN", "inf", "120.001"] {
        assert!(
            add(&mut policy, &format!("timeout={value}"), "$done()").is_err(),
            "{value}"
        );
    }
}

#[tokio::test]
async fn expired_host_messages_cannot_start_storage_or_http_work() {
    // Count decoding against the deadline, even when the call arrived in time.
    let data = "\n".repeat(MAX_BODY.min(4 * 1024 * 1024));
    let storage = Arc::new(Memory::default());
    for message in [
        json!({"op": "write", "data": data}),
        json!({"op": "http", "method": "POST", "options": {
            "url": "http://127.0.0.1:0/", "body": data
        }}),
    ] {
        let input = message.to_string();
        assert!(input.len() <= MAX_MESSAGE);
        let (_alive, cancelled) = tokio::sync::watch::channel(());
        let mut session = host::Session {
            events: events::Events::new(SLOTS.acquire().await.unwrap(), cancelled, Arc::default()),
            storage: Arc::<Memory>::clone(&storage),
            calls: 0,
            requests: 0,
            pending: None,
            output: None,
            deadline: Instant::now() + MAX_SCRIPT_TIMEOUT,
            execution_deadline: Instant::now() + Duration::from_millis(1),
        };
        let result = session.call(&input, None);
        assert!(storage.0.lock().is_none());
        assert_eq!(session.requests, 0);
        assert_eq!(result.unwrap_err().to_string(), "script deadline exceeded");
    }
}

#[tokio::test]
async fn first_script_wins_and_only_mutates_the_routed_origin() {
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "requires-body=true,argument=xyz",
        r#"
        const h = $request.headers;
        if (!("X-Remove" in h) || !Object.prototype.hasOwnProperty.call(h, "X-Remove")) throw Error();
        const key = Symbol();
        h[key] = 1;
        if (h[key] !== 1 || !delete h[key] || key in h) throw Error();
        delete h["X-Remove"];
        h["X-Script"] = $script.name;
        h["X-Count"] = 42;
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
    assert_eq!(req.headers()["x-count"], "42");
    assert_eq!(req.headers()["content-length"], "6");
    assert!(!req.headers().contains_key("transfer-encoding"));
    assert!(!req.headers().contains_key("x-remove"));
    assert_eq!(
        req.into_body().collect().await.unwrap().to_bytes(),
        "abcxyz"
    );
    for target in [
        "https://other.org/path",
        "https://example.org:444/path",
        "https://example.org:bad/path",
        "https://example.org.:444/path",
        "https://example.org:443:443/path",
        "https://example.org../path",
        "https://user@example.org/path",
        "http://example.org/path",
    ] {
        let mut other = PolicyBuilder::default();
        add(&mut other, "", &format!("$done({{url:'{target}'}});")).unwrap();
        let mut req = request();
        let original = url.clone();
        assert!(other
            .scripts
            .request(&mut req, &mut url, "id")
            .await
            .unwrap()
            .is_none());
        assert_eq!(url, original, "{target}");
        assert_eq!(req.uri(), "/abc");
        assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "abc");
    }
    let mut same = PolicyBuilder::default();
    add(&mut same, "", "$done({url:'https://EXAMPLE.org.:443'});").unwrap();
    let mut req = request();
    same.scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    assert_eq!(url, "https://example.org/");
    assert_eq!(req.uri(), "/");
}

#[tokio::test]
async fn null_completion_passes_through_and_finishes_the_hook() {
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "",
        "try { $done(null) } catch {} $done({abort:true})",
    )
    .unwrap();
    let mut url = "https://example.org/abc".to_owned();
    let mut req = request();
    let local = policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    assert!(local.is_none());
    assert_eq!(req.uri(), "/abc");
    assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "abc");
}

#[tokio::test]
async fn invalid_utf8_skips_text_hooks_before_worker_admission() {
    use futures_util::FutureExt;
    let mut policy = PolicyBuilder::default();
    add(&mut policy, "requires-body=true", "$done({abort:true})").unwrap();
    let wire = Bytes::from_static(&[0xff, 0, 1]);
    let mut req = Request::new(body::full(wire.clone()));
    let mut url = "https://example.org/abc".to_owned();
    let result = policy
        .scripts
        .request(&mut req, &mut url, "id")
        .now_or_never()
        .expect("text hook waited for a worker");
    assert!(result.unwrap().is_none());
    assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), wire);
}

#[tokio::test]
async fn pending_bodies_do_not_reserve_workers_and_empty_bodies_reach_scripts() {
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "requires-body=true",
        r#"
        if ($request.body !== "") throw Error();
        $done({response:{status:201}});
    "#,
    )
    .unwrap();
    let hook = &policy.scripts.requests[0];
    let pending = futures_util::future::join_all((0..4).map(|_| async {
        let mut body = StreamBody::new(stream::pending()).boxed_unsync();
        let mut event = hook.event(&json!({}), "http-request");
        hook.run(
            &Arc::default(),
            json!({}),
            None,
            &HeaderMap::new(),
            &mut body,
            &mut event,
        )
        .await
    }));
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    let mut req = Request::new(body::full(Bytes::new()));
    let mut url = "https://example.org/abc".to_owned();
    let local = tokio::time::timeout(
        Duration::from_secs(2),
        policy.scripts.request(&mut req, &mut url, "id"),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(local.status(), 201);

    let line = "reply = type=http-response,pattern=.,script-path=b.js,requires-body=true,binary-body-mode=true";
    let scripts = meow_module::parse_scripts([line], std::env::consts::OS).unwrap();
    let mut reply = PolicyBuilder::default();
    reply
        .add_script(
            &scripts[0],
            Arc::from(
                r#"
        if (!($response.body instanceof Uint8Array) || $response.body.length) throw Error();
        $done({status:202});
    "#,
            ),
            Arc::new(Memory::default()),
        )
        .unwrap();
    let hook = reply.scripts.response_hook(&url, "id", &mut req).unwrap();
    let mut response = Response::new(body::full(Bytes::new()));
    hook.apply(&mut response).await.unwrap();
    assert_eq!(response.status(), 202);
}

#[tokio::test]
async fn response_uses_request_id_and_nested_http_callbacks() {
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for method in [Method::GET, Method::POST, Method::POST, Method::GET] {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<hyper::body::Incoming>| async {
                assert_eq!(request.method(), method);
                let reply = if method == Method::GET {
                    "tag"
                } else {
                    let headers = request.headers();
                    assert_eq!(headers.get_all(header::CONTENT_TYPE).iter().count(), 1);
                    let expected = if headers.contains_key("x-list") {
                        assert_eq!(headers.get_all("x-list").iter().count(), 2);
                        "application/json"
                    } else {
                        "application/other+json"
                    };
                    assert_eq!(headers[header::CONTENT_TYPE], expected);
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
        std::env::consts::OS,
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
            $httpClient.post({url: $argument, body: {value}, headers: {"Content-Type":"application/other+json"}}, (err, res, data) => {
                if (err) throw Error();
                const headers = ["a", "b"].map(value => ({field:"X-List", value}));
                $httpClient.post({url: $argument, body: {value}, headers, "full-header-mode":true}, (err, res, next) => {
                    if (err || !Array.isArray(res.headers) || data !== next) throw Error();
                    $httpClient.get($argument);
                    $done({status: 201, headers: {"X-Result": data}, body: $response.body + data});
                });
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
async fn idle_upstream_error_drains_in_flight_local_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (_, task, mut client, mut server) = crate::tests::open_session(|policy| {
        add(
            policy,
            "",
            r#"$done({response:{body: "x".repeat(131072)}})"#,
        )
        .unwrap();
    })
    .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
            .await
            .unwrap();
        // Wait for the local reply to fill the small client pipe before
        // sending an unsolicited HTTP response on the idle upstream.
        let mut reply = vec![client.read_u8().await.unwrap()];
        server
            .write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        assert!(server.read_u8().await.is_err());
        client.read_to_end(&mut reply).await.unwrap();
        assert!(task.await.unwrap().is_err());
        let reply = std::str::from_utf8(&reply).unwrap();
        let (_, body) = reply.split_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), 131072);
        assert!(body.bytes().all(|b| b == b'x'));
    })
    .await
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
        $notification.post(123, null, $persistentStore.read());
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
    let notification = receiver.try_recv().unwrap();
    assert_eq!(notification.title, "123");
    assert_eq!(notification.subtitle, "");
    assert_eq!(notification.body, r#"{"count":2}"#);
}

#[tokio::test]
async fn full_size_unicode_json_body_survives_parse_edit_and_stringify() {
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "requires-body=true,timeout=30",
        r#"
        const data = JSON.parse($request.body);
        data.id = 2;
        $done({body: JSON.stringify(data)});
        "#,
    )
    .unwrap();
    let prefix = r#"{"id":1,"value":"🦀"#;
    let suffix = r#""}"#;
    let len = MAX_BODY - prefix.len() - suffix.len();
    let padding = format!("{}{}", r#"\n"#.repeat(len / 2), "a".repeat(len % 2));
    let input = Bytes::from(format!("{prefix}{padding}{suffix}"));
    let mut req = Request::new(body::full(input.clone()));
    let mut url = "https://example.org/abc".to_owned();
    policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    let output = req.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(output.len(), MAX_BODY);
    assert!(output.starts_with(br#"{"id":2"#));
    assert!(output[7..] == input[7..]);
}

#[tokio::test]
async fn zero_filled_binary_body_survives_http_client_and_done() {
    // A JSON string of this many NULs exceeds MAX_MESSAGE after escaping.
    let mut input = vec![0; MAX_BODY];
    for byte in 0..=u8::MAX {
        input[byte as usize] = byte;
    }
    http_client_round_trip(
        Bytes::from(input),
        true,
        r#"
        const body = $request.body;
        $httpClient.post({url: $argument, body, headers: {"X-Size": body.length}, "binary-mode": true},
            (err, res, data) => {
                if (err || !(data instanceof Uint8Array)) throw Error();
                $done({body: data.subarray(1)});
            });
        "#,
    )
    .await;
}

#[tokio::test]
async fn full_size_escaped_unicode_body_survives_http_client_and_done() {
    let prefix = "a🦀";
    let input = format!("{prefix}{}", "\n".repeat(MAX_BODY - prefix.len()));
    http_client_round_trip(
        Bytes::from(input),
        false,
        r#"
        const body = $request.body;
        // The single emoji occupies two UTF-16 units and four UTF-8 bytes.
        $httpClient.post({url: $argument, body, headers: {"X-Size": body.length + 2}},
            (err, res, data) => {
                if (err || data !== body) throw Error();
                $done({body: data.slice(1)});
            });
        "#,
    )
    .await;
}

async fn http_client_round_trip(input: Bytes, binary: bool, script: &str) {
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = async {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(|request: Request<hyper::body::Incoming>| async {
            assert_eq!(request.headers()["x-size"], input.len().to_string());
            let bytes = request.into_body().collect().await?.to_bytes();
            assert!(bytes == input);
            Ok::<_, hyper::Error>(Response::new(body::full(bytes)))
        });
        http1::Builder::new()
            .keep_alive(false)
            .serve_connection(TokioIo::new(stream), service)
            .await
            .unwrap();
    };
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        &format!(
            "requires-body=true,binary-body-mode={binary},argument=http://{address}/,timeout=30"
        ),
        script,
    )
    .unwrap();
    let mut req = Request::new(body::full(input.clone()));
    let mut url = "https://example.org/abc".to_owned();
    let hook = async {
        policy
            .scripts
            .request(&mut req, &mut url, "id")
            .await
            .unwrap();
        let output = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(output.len(), input.len() - 1);
        assert!(output == input.slice(1..));
    };
    tokio::time::timeout(Duration::from_secs(35), async {
        tokio::join!(server, hook)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn oversized_stream_replays_every_frame_and_gzip_has_a_decoded_cap() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let parts = [b"ab", b"cd", b"ef"].map(|bytes| Ok(Frame::data(Bytes::from_static(bytes))));
    let mut stream = StreamBody::new(stream::iter(parts)).boxed_unsync();
    assert!(body::read(&mut stream, &HeaderMap::new(), 3, true)
        .await
        .unwrap()
        .is_err());
    assert_eq!(stream.collect().await.unwrap().to_bytes(), "abcdef");
    let mut req = request();
    assert!(body::read(req.body_mut(), &HeaderMap::new(), 2, false)
        .await
        .is_err());

    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(&[b'a'; 4096]).unwrap();
    let bytes = Bytes::from(encoder.finish().unwrap());
    let mut stream = body::full(bytes.clone());
    let mut fields = HeaderMap::new();
    fields.insert(header::CONTENT_ENCODING, HeaderValue::from_static("GZip"));
    assert!(body::read(&mut stream, &fields, 256, true)
        .await
        .unwrap()
        .is_err());
    assert_eq!(
        body::read(&mut stream, &fields, 4096, true)
            .await
            .unwrap()
            .unwrap()
            .len(),
        4096
    );
    fields.append(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
    assert!(body::read(&mut stream, &fields, 4096, true)
        .await
        .unwrap()
        .is_err());
    fields.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static("gzip, br"),
    );
    assert!(body::read(&mut stream, &fields, 4096, true)
        .await
        .unwrap()
        .is_err());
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
        // Queue timeout also passes the message through. Require an actual
        // result to distinguish that fallback from a released worker.
        let mut next = PolicyBuilder::default();
        add(&mut next, "", "$done({response:{status:201}})").unwrap();
        let response = next
            .scripts
            .request(&mut request(), &mut url, "id")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), 201);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_size_control_text_is_independent_of_json_escaping() {
    let mut text = String::from("a🦀");
    text.push_str(&"\0".repeat(MAX_BODY - text.len()));
    http_client_round_trip(
        Bytes::from(text),
        false,
        r#"
        const body = $request.body;
        $httpClient.post({url: $argument, body, headers: {"X-Size": body.length + 2}},
            (err, res, data) => {
                if (err || body !== data || !data.endsWith("\0")) throw Error();
                $done({body: data.slice(1)});
            });
        "#,
    )
    .await;
}

#[tokio::test]
async fn native_binary_snapshots_views_at_dispatch_and_completion() {
    let bytes = Bytes::from_static(&[42, 0, 255, 99]);
    http_client_round_trip(
        bytes,
        true,
        r#"
        const buf = new Uint8Array([7, ...$request.body, 8]);
        const view = new DataView(buf.buffer, 1, 4);
        Uint8Array.prototype.slice = function () { return this; };
        globalThis.Uint8Array = () => { throw Error(); };
        ArrayBuffer.isView = () => false;
        $httpClient.post({url:$argument, body:view, headers:{"X-Size":4}, "binary-mode":true},
            (err, res, data) => {
                if (err) throw Error();
                $done({body:new DataView(data.buffer, 1, 3)});
                data.fill(0);
            });
        buf.fill(0);
    "#,
    )
    .await;
}

#[tokio::test]
async fn guest_mutation_does_not_alias_replay_on_exception_timeout_or_invalid_result() {
    for source in [
        "$request.body.fill(0); throw Error()",
        "$request.body.fill(0); for (;;) {}",
        "$request.body.fill(0); $done({headers:{bad:'true'},body:new Uint8Array(10485761)})",
        "$request.body.fill(0); $done({headers:{bad:'true'},body:42})",
        r#"$done({headers:{bad:'true'},body:"\uD800"})"#,
        "try { $done({body:false}) } catch {} $done({headers:{bad:'true'}})",
        "$done({body:'leak',toJSON(){}}); $done({headers:{bad:'true'}})",
        "$done({body:'leak',toJSON(){return {response:{status:201}}}})",
        "$done({response:{body:'leak',toJSON(){return null}}})",
        "$done({response:{body:'leak'},toJSON(){return {}}})",
        r#"$done({body:'leak'}); __meowResult = () => '{"response":{}}'"#,
        "$done({response:{body:'leak'}}); __meowResult = () => '{}'",
        "$done({get body() { $done({body:'leak'}); return 42; }})",
    ] {
        let mut policy = PolicyBuilder::default();
        add(
            &mut policy,
            "requires-body=true,binary-body-mode=true,timeout=0.2",
            source,
        )
        .unwrap();
        let mut req = request();
        let mut url = "https://example.org/abc".to_owned();
        let local = policy
            .scripts
            .request(&mut req, &mut url, "id")
            .await
            .unwrap();
        assert!(local.is_none(), "{source}");
        assert!(!req.headers().contains_key("bad"));
        assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "abc");
    }
}

#[tokio::test]
async fn invalid_client_bodies_fail_asynchronously_and_cannot_forge_completion() {
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "requires-body=true",
        r#"
        let sync = true;
        let failed = 0;
        function verify(error, response, data) {
            if (sync || !error || response !== null || data !== null) throw Error();
            if (++failed === 4) {
                $httpClient.post({url:"invalid",body:"leak"});
                $done({headers:{"X-Done":"ok"}});
                JSON.stringify = () => "done";
            }
        }
        for (const body of [false, 123, new Uint8Array(10485761)]) {
            $httpClient.post({url:"invalid",body}, verify);
        }
        $httpClient.post({body:"leak",toJSON(){return {url:"invalid"}}}, verify);
        sync = false;
        "#,
    )
    .unwrap();
    let mut req = request();
    let mut url = "https://example.org/abc".to_owned();
    policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    assert_eq!(req.headers()["x-done"], "ok");
    assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "abc");
}

#[tokio::test]
async fn native_empty_output_replaces_the_original_body() {
    for source in ["$done({body:''})", "$done({body:new Uint8Array()})"] {
        let mut policy = PolicyBuilder::default();
        add(&mut policy, "requires-body=true", source).unwrap();
        let mut req = request();
        let mut url = "https://example.org/abc".to_owned();
        policy
            .scripts
            .request(&mut req, &mut url, "id")
            .await
            .unwrap();
        assert_eq!(req.headers()[header::CONTENT_LENGTH], "0");
        assert!(req
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }
}
