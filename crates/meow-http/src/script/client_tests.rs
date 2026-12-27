use super::session_tests::run;
use super::*;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

async fn serve(other: Option<String>) -> (String, JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let driver = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let requests = std::sync::atomic::AtomicUsize::new(0);
        let service = service_fn(|req: Request<hyper::body::Incoming>| {
            requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let other = other.clone();
            async move {
                let (parts, incoming) = req.into_parts();
                let input = incoming.collect().await?.to_bytes();
                let mut builder = Response::builder();
                let result = match parts.uri.path() {
                    "/loop" | "/temporary" | "/see" => {
                        let (status, path) = match parts.uri.path() {
                            "/temporary" => (307, "/echo"),
                            "/see" => (303, "/echo"),
                            _ => (302, "/loop"),
                        };
                        builder = builder.status(status).header(header::LOCATION, path);
                        String::new()
                    }
                    "/cross" => {
                        builder = builder.status(302).header(header::LOCATION, other.unwrap());
                        String::new()
                    }
                    "/credentials" => {
                        if ["authorization", "cookie", "x-api-key"]
                            .iter()
                            .any(|k| parts.headers.contains_key(*k))
                        {
                            "leaked".to_owned()
                        } else {
                            "clean".to_owned()
                        }
                    }
                    "/slow" => {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        "late".to_owned()
                    }
                    _ => format!("{}:{}", parts.method, String::from_utf8_lossy(&input)),
                };
                Ok::<_, hyper::Error>(builder.body(body::full(Bytes::from(result))).unwrap())
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await;
        requests.into_inner()
    });
    (base, driver)
}

#[tokio::test]
async fn methods_and_redirects_reuse_one_socket_without_replaying_dropped_bodies() {
    let (url, driver) = serve(None).await;
    let output = run(r#"
        function send(method, path, opts = {}) {
            return new Promise((resolve, reject) => {
                $httpClient[method]({url:$argument+path, body:method==="head"?undefined:"v", ...opts},
                    (e,r,d) => e ? reject(e) : resolve(r.status+"-"+d));
            });
        }
        (async () => {
            const result = [];
            for (const method of ["put","patch","delete","head","options"]) {
                result.push(await send(method,"/echo"));
            }
            result.push(await send("post","/temporary"));
            result.push(await send("post","/see"));
            result.push(await send("get","/loop",{"auto-redirect":false}));
            $done({headers:{result:result.join("|")}});
        })();
    "#, &format!("argument={url}")).await;
    assert_eq!(
        output,
        "200-PUT:v|200-PATCH:v|200-DELETE:v|200-|200-OPTIONS:v|200-POST:v|200-GET:|302-"
    );
    assert_eq!(driver.await.unwrap(), 10);
}

#[tokio::test]
async fn cross_origin_redirect_removes_caller_credentials() {
    let (target, target_driver) = serve(None).await;
    let (url, source_driver) = serve(Some(format!("{target}/credentials"))).await;
    let output = run(r#"
        $httpClient.get({url:$argument+"/cross",headers:{Authorization:"private", Cookie:"id=1", "X-API-Key":"private"}},
            (err, response, data) => $done({headers:{result:data}}));
    "#, &format!("argument={url}")).await;
    assert_eq!(output, "clean");
    assert_eq!(source_driver.await.unwrap(), 1);
    assert_eq!(target_driver.await.unwrap(), 1);
}

#[tokio::test]
async fn redirect_loop_response_limit_timeout_and_unknown_policy_fail_in_callback() {
    for (path, options) in [
        ("/loop", "{}"),
        ("/echo", r#"{"max-response-size":2}"#),
        ("/slow", r#"{"timeout":0.1}"#),
        ("/echo", r#"{"policy":"does-not-exist"}"#),
    ] {
        let (url, driver) = serve(None).await;
        let script = format!(
            r#"
            $httpClient.get({{url:$argument,...{options}}}, (err, response, data) =>
                $done({{headers:{{result:err && !response && data === null ? "error":"unexpected"}}}}));
        "#
        );
        assert_eq!(
            run(&script, &format!("argument={url}{path}")).await,
            "error"
        );
        if path == "/loop" {
            assert_eq!(driver.await.unwrap(), 6);
        } else {
            driver.abort();
        }
    }
}
