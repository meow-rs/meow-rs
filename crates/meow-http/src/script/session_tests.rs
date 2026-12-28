use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

pub(super) async fn run(source: &str, options: &str) -> String {
    let mut policy = PolicyBuilder::default();
    add(&mut policy, options, source).unwrap();
    let mut req = request();
    let mut url = "https://example.org/abc".to_owned();
    policy
        .scripts
        .request(&mut req, &mut url, "id")
        .await
        .unwrap();
    req.headers()
        .get("result")
        .map(|s| s.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

async fn receive(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        data.push(stream.read_u8().await.unwrap());
    }
    stream
}

async fn respond(mut stream: TcpStream) {
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        .await
        .unwrap();
}

#[tokio::test]
async fn surge_host_detection_selects_storage_and_completion_apis() {
    let result = run(
        r#"
        const env = globalThis.$environment;
        if (env?.["surge-version"]) {
            if (typeof env["surge-version"] !== "string") throw Error();
            $persistentStore.write(env["meow-version"], "version");
            $done({headers: {result: [env.system, env["surge-version"],
                                     $persistentStore.read("version")].join("/")}});
        }
        "#,
        "",
    )
    .await;
    let system = match std::env::consts::OS {
        "ios" => "iOS",
        "macos" => "macOS",
        "linux" => "Linux",
        _ => unreachable!(),
    };
    assert_eq!(
        result,
        format!("{system}/0.0.0/{}", env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn timers_deliver_arguments_in_order_and_drain_nested_jobs() {
    let result = run(
        r#"
        let order = [];
        const cancelled = setTimeout(() => $done(), 0);
        clearTimeout(cancelled);
        clearTimeout(cancelled);
        Promise.resolve().then(() => order.push("start"));
        setTimeout(async (a, b) => {
            order.push(a);
            await Promise.resolve();
            await Promise.resolve();
            order.push(b);
            setTimeout(() => {
                $done({headers:{result:order.join("-")}});
                $done();
            }, 0);
        }, 0, "one", "two");
        setTimeout(() => order.push("three"), 0);
        setTimeout(() => $done(), 30000);
    "#,
        "",
    )
    .await;
    assert_eq!(result, "start-one-two-three");
}

#[tokio::test]
async fn http_requests_overlap_and_callbacks_can_schedule_promises_and_timers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let options = format!("argument=http://{}/", listener.local_addr().unwrap());
    let script = run(
        r#"
        let count = 0;
        const fetch = () => new Promise((resolve, reject) => {
            $httpClient.get($argument, (err, _, data) => err ? reject(err) : resolve(data));
        });
        Promise.all(Array.from({length: 4}, fetch)).then(values => {
            setTimeout(() => $done({headers:{result:values.join("")}}), 1);
        });
    "#,
        &options,
    );
    let server = async {
        // No connection receives a response until all four requests arrive.
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(receive(&listener).await);
        }
        for stream in streams {
            respond(stream).await;
        }
    };
    timeout(Duration::from_secs(6), async {
        let (value, ()) = tokio::join!(script, server);
        assert_eq!(value, "okokokok");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn suspended_sessions_release_execution_slots_and_cancel_sockets_on_drop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let options = format!(
        "timeout=20,argument=http://{}/",
        listener.local_addr().unwrap()
    );
    let mut tasks = tokio::task::JoinSet::new();
    timeout(Duration::from_secs(10), async {
        let mut sockets = Vec::new();
        for _ in 0..4 {
            let options = options.clone();
            tasks.spawn(async move {
                run(
                    r#"$httpClient.get({url:$argument,timeout:20}, () => $done())"#,
                    &options,
                )
                .await
            });
            sockets.push(receive(&listener).await);
        }
        // The four connections still need a response. A fifth invocation
        // must be able to run while the first four are suspended.
        assert_eq!(run("$done({headers:{result:'live'}})", "").await, "live");
        tasks.shutdown().await;
        for mut socket in sockets {
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn completion_cancels_pending_work_and_limits_bound_admission() {
    let value = run(
        r#"
        const timers = Array.from({length:64}, () => setTimeout(() => $done(), 20000));
        if (setTimeout(() => {}, 0) !== 0) throw Error();
        clearTimeout(timers[0]);
        if (!setTimeout(() => {}, 30000)) throw Error();
        let errors = 0;
        for (let i = 0; i < 17; i++) {
            $httpClient.get("invalid", err => {
                if (err && ++errors === 17) $done({headers:{result:"bounded"}});
            });
        }
    "#,
        "",
    )
    .await;
    assert_eq!(value, "bounded");
}

#[tokio::test]
async fn guest_cannot_replace_the_result_reader_after_a_wait() {
    let output = run(
        r#"
        setTimeout(() => {
            $done({headers:{result:"original"}});
            __meowResult = () => '{"headers":{"result":"forged"}}';
        }, 1);
    "#,
        "",
    )
    .await;
    assert_eq!(output, "");
}

#[tokio::test]
async fn waiting_pauses_the_execution_budget_without_refilling_it() {
    let permit = SLOTS.acquire().await.unwrap();
    let (_alive, cancelled) = tokio::sync::watch::channel(());
    tokio::task::spawn_blocking(move || {
        let mut session = host::Session {
            events: events::Events::new(permit, cancelled, Arc::default()),
            storage: Arc::new(Memory::default()),
            calls: 0,
            requests: 0,
            pending: None,
            output: None,
            deadline: Instant::now() + Duration::from_secs(5),
            execution_deadline: Instant::now() + Duration::from_millis(100),
        };
        for id in 1..=2 {
            session.events.timer(id, 150).unwrap();
            let before = session.remaining().unwrap();
            assert!(session.next_turn().unwrap());
            assert!(session.remaining().unwrap() <= before);
            assert_eq!(session.events.take().unwrap()["id"], id);
        }

        // The callback must be interrupted by the shorter execution limit.
        let deadline = session.deadline;
        let result = engine::run(
            "setTimeout(() => { for (;;) {} }, 1)",
            r#"{"request":{"headers":{}},"script":{},"argument":null}"#,
            session,
        );
        assert!(result.err().unwrap().is::<host::DeadlineExceeded>());
        assert!(Instant::now() < deadline);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn deadline_bounds_timer_wait_and_synchronous_callbacks() {
    for script in [
        "setTimeout(() => $done({headers:{result:'late'}}), 30000)",
        "setTimeout(() => { for (;;) {} }, 0)",
        "setTimeout(() => { const spin = () => Promise.resolve().then(spin); spin(); }, 0)",
    ] {
        assert_eq!(run(script, "timeout=0.1").await, "");
    }
    for _ in 0..20 {
        assert_eq!(
            run("setTimeout(() => $done({headers:{result:'ok'}}), 0)", "").await,
            "ok"
        );
    }
}
