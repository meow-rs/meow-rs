use super::*;

const URL: &str = "https://example.org/abc";

fn response_policy(source: &str, buffered: bool) -> PolicyBuilder {
    let mut policy = PolicyBuilder::default();
    let line =
        format!("reply = type=http-response,pattern=.,script-path=b.js,requires-body={buffered}");
    let scripts = meow_module::parse_scripts([line.as_str()], std::env::consts::OS).unwrap();
    policy
        .add_script(&scripts[0], Arc::from(source), Arc::new(Memory::default()))
        .unwrap();
    policy
}

#[tokio::test]
async fn invalid_request_or_local_reply_preserves_uri_headers_and_wire_body() {
    for (options, changes) in [
        (
            "requires-body=true",
            r#"{url:$request.url+"/new",headers:{"bad name":"x"},body:"changed"}"#,
        ),
        (
            "requires-body=true",
            r#"{url:"https://other.org/",headers:{ok:"x"},body:"changed"}"#,
        ),
        (
            "requires-body=true",
            r##"{url:$request.url+"#frag",headers:{ok:"x"}}"##,
        ),
        (
            "",
            r#"{url:$request.url+"/new",headers:{ok:"x"},body:"not buffered"}"#,
        ),
        (
            "requires-body=true",
            r#"{response:{status:101,body:"bad"}}"#,
        ),
        (
            "requires-body=true",
            r#"{response:{status:600,headers:{ok:"x"}}}"#,
        ),
        (
            "requires-body=true",
            r#"{response:{status:201,headers:{ok:"a\r\nb"}}}"#,
        ),
        (
            "requires-body=true",
            r#"{response:{status:201},url:$request.url+"/new"}"#,
        ),
        (
            "requires-body=true",
            r#"{response:{status:201,body:"reply"},body:"request"}"#,
        ),
        (
            "requires-body=true",
            r#"{url:$request.url+"/new",headers:{ok:"x"},body:"x".repeat(10485761)}"#,
        ),
    ] {
        let mut policy = PolicyBuilder::default();
        add(&mut policy, options, &format!("$done({changes})")).unwrap();
        let mut req = request();
        let original = req.headers().clone();
        let mut url = URL.to_owned();
        let local = policy
            .scripts
            .request(&mut req, &mut url, "id")
            .await
            .unwrap();
        assert!(local.is_none(), "{changes}");
        assert_eq!(url, URL);
        assert_eq!(req.uri(), "/abc");
        assert_eq!(req.headers(), &original);
        assert_eq!(req.into_body().collect().await.unwrap().to_bytes(), "abc");
    }
}

#[tokio::test]
async fn invalid_response_leaves_status_headers_and_body_together() {
    for (buffered, changes) in [
        (
            true,
            r#"{status:201,headers:{ok:"invalid\nvalue"},body:"new"}"#,
        ),
        (
            true,
            r#"{status:201,headers:{ok:"x".repeat(65536)},body:"new"}"#,
        ),
        (true, r#"{status:103,headers:{ok:"x"},body:"new"}"#),
        (true, r#"{status:700,headers:{ok:"x"},body:"new"}"#),
        (
            false,
            r#"{status:204,headers:{ok:"x"},body:"not buffered"}"#,
        ),
        (
            true,
            r#"{status:204,headers:{ok:"x"},body:{unexpected:true}}"#,
        ),
        (
            true,
            r#"{status:201,headers:{ok:"x"},body:"x".repeat(10485761)}"#,
        ),
    ] {
        let policy = response_policy(&format!("$done({changes})"), buffered);
        let hook = policy
            .scripts
            .response_hook(URL, "id", &mut request())
            .unwrap();
        let mut reply = Response::builder()
            .status(202)
            .header("x-original", "ok")
            .header(header::CONTENT_LENGTH, "3")
            .header(header::ETAG, "original")
            .body(body::full(Bytes::from_static(b"abc")))
            .unwrap();
        let original = reply.headers().clone();
        hook.apply(&mut reply).await.unwrap();
        assert_eq!(reply.status(), 202, "{changes}");
        assert_eq!(reply.headers(), &original);
        assert_eq!(reply.into_body().collect().await.unwrap().to_bytes(), "abc");
    }
}

#[tokio::test]
async fn local_and_upstream_replies_obey_no_content_framing() {
    for (method, status) in [
        (Method::HEAD, 200),
        (Method::GET, 204),
        (Method::GET, 205),
        (Method::GET, 304),
    ] {
        let mut req = request();
        *req.method_mut() = method;
        let changes = format!(r#"{{status:{status},body:"new!"}}"#);
        let mut policy = PolicyBuilder::default();
        add(&mut policy, "", &format!("$done({{response:{changes}}})")).unwrap();
        let mut url = URL.to_owned();
        let local = policy
            .scripts
            .request(&mut req, &mut url, "id")
            .await
            .unwrap()
            .unwrap();
        let policy = response_policy(&format!("$done({changes})"), true);
        let hook = policy.scripts.response_hook(URL, "id", &mut req).unwrap();
        let mut reply = Response::builder()
            .header(header::TRANSFER_ENCODING, "chunked")
            .body(body::full(Bytes::from_static(b"abc")))
            .unwrap();
        hook.apply(&mut reply).await.unwrap();
        for response in [local, reply] {
            assert_eq!(response.status(), status);
            assert!(!response.headers().contains_key(header::TRANSFER_ENCODING));
            if matches!(status, 204 | 205) {
                assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
            } else {
                assert_eq!(response.headers()[header::CONTENT_LENGTH], "4");
            }
            assert!(response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
    }
}

#[tokio::test]
async fn explicit_abort_and_invalid_wire_framing_still_fail() {
    use tokio::io::AsyncWriteExt;
    let mut policy = PolicyBuilder::default();
    add(
        &mut policy,
        "requires-body=true",
        "$done({abort:true,status:'invalid'})",
    )
    .unwrap();
    let mut url = URL.to_owned();
    let error = policy
        .scripts
        .request(&mut request(), &mut url, "id")
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "request aborted by script");
    let (_, task, mut client, _origin) = crate::tests::open_session(|policy| {
        add(
            policy,
            "requires-body=true",
            "$done({response:{status:201}})",
        )
        .unwrap();
    })
    .await;
    client.write_all(b"POST /abc HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\nbad-size\r\n").await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
}
