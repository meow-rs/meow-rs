#![cfg(unix)]

use super::*;
use hickory_proto::serialize::binary::BinEncodable;
use std::time::Duration;
use tokio::net::TcpStream;

fn cached_resolver(octet: u8) -> Arc<Resolver> {
    let resolver = Arc::new(Resolver::new(
        Vec::new(),
        Vec::new(),
        meow_common::DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        true,
        true,
    ));
    resolver.preload_cache(
        "example.com",
        &[std::net::Ipv4Addr::new(10, 0, 0, octet).into()],
        Duration::from_secs(300),
    );
    resolver
}

fn query() -> Vec<u8> {
    let mut message = Message::new(123, MessageType::Query, hickory_proto::op::OpCode::Query);
    message.add_query(hickory_proto::op::Query::query(
        "example.com".parse().unwrap(),
        RecordType::A,
    ));
    message.to_bytes().unwrap()
}

async fn ask(stream: &mut TcpStream, octet: u8) {
    tokio::time::timeout(Duration::from_secs(2), async {
        let q = query();
        stream.write_u16(q.len() as u16).await.unwrap();
        stream.write_all(&q).await.unwrap();
        let n = stream.read_u16().await.unwrap();
        let mut answer = vec![0; n as usize];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer[answer.len() - 4..], &[10, 0, 0, octet]);
    })
    .await
    .expect("cached TCP query remains available");
}

// RLIMIT is process-wide. Run only this test in a fresh child; a parent watchdog
// also detects a single-thread accept busy loop (which would starve Tokio timers).
#[tokio::test]
async fn graceful_stop_releases_sockets_and_drains_idle_tcp_clients() {
    let bound = DnsServer::new(cached_resolver(3), "127.0.0.1:0".parse().unwrap())
        .bind()
        .await
        .unwrap();
    let addr = bound.local_addr().unwrap();
    let weak = bound.socket_weak();
    let shutdown = bound.shutdown_handle();
    let task = tokio::spawn(bound.run());

    // Prove both transports serve before shutdown, and keep an idle TCP
    // client open so drain must stop it instead of hanging for the timeout.
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(&query(), addr).await.unwrap();
    let mut answer = [0; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&answer[n - 4..n], &[10, 0, 0, 3]);
    let mut idle = TcpStream::connect(addr).await.unwrap();
    ask(&mut idle, 3).await;

    shutdown.stop();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("graceful shutdown must finish within the bound")
        .expect("server task")
        .expect("server run result");
    assert!(
        weak.upgrade().is_none(),
        "graceful stop must release the UDP socket before returning"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), idle.read(&mut [0u8; 1]))
            .await
            .unwrap()
            .unwrap(),
        0,
        "idle TCP client must observe close during shutdown"
    );
    DnsServer::new(cached_resolver(4), addr)
        .bind()
        .await
        .expect("port must be reusable after graceful stop");
}

#[cfg(unix)]
#[test]
fn tcp_emfile_preserves_cached_tcp_udp_and_recovers() {
    const CHILD: &str = "MEOW_DNS_EMFILE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(emfile_child());
        return;
    }
    // Under a configured Cargo target runner (for example qemu-user sets
    // CARGO_TARGET_<TRIPLE>_RUNNER), exec the child through that exact target
    // runner; native test runs execute current_exe directly. Empty values are
    // ignored and Cargo's whitespace-separated runner tokens are forwarded as
    // separate argv entries.
    let runner_key = format!(
        "CARGO_TARGET_{}_RUNNER",
        env!("MEOW_DNS_TEST_TARGET_TRIPLE")
            .replace('-', "_")
            .to_uppercase()
    );
    let runner = std::env::var_os(&runner_key).filter(|value| !value.is_empty());
    let mut cmd = std::process::Command::new("sh");
    cmd.args(["-c", "ulimit -n 96; exec \"$@\"", "dns-emfile"]);
    if let Some(runner) = runner {
        cmd.args(runner.to_string_lossy().split_whitespace());
    }
    cmd.arg(std::env::current_exe().unwrap());
    cmd.args([
        "--exact",
        "server::admission_tests::tcp_emfile_preserves_cached_tcp_udp_and_recovers",
        "--nocapture",
    ]);
    cmd.env(CHILD, "1");
    let mut child = cmd.spawn().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "EMFILE child failed: {status}");
            break;
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("EMFILE child hung (possible accept busy loop)");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
async fn emfile_child() {
    let bound = DnsServer::new(cached_resolver(1), "127.0.0.1:0".parse().unwrap())
        .bind()
        .await
        .unwrap();
    let addr = bound.local_addr().unwrap();
    let slot = bound.resolver_slot();
    let task = tokio::spawn(bound.run());
    let mut existing = TcpStream::connect(addr).await.unwrap();
    ask(&mut existing, 1).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Reserve the client's FD before exhausting the child. connect() then
    // queues a genuine connection that accept() cannot allocate an FD for.
    let pending = tokio::net::TcpSocket::new_v4().unwrap();
    let mut files = Vec::new();
    loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => files.push(file),
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(24));
                eprintln!("actual EMFILE reached with {} held files", files.len());
                break;
            }
        }
    }
    let pending = pending.connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(180)).await;
    if task.is_finished() {
        panic!("DNS listener exited under EMFILE: {:?}", task.await);
    }
    // No upstream sockets are needed: both generations are fresh cache hits.
    *slot.write() = crate::server::ResolverGen {
        resolver: cached_resolver(2),
        enabled: true,
    };
    ask(&mut existing, 2).await;
    udp.send_to(&query(), addr).await.unwrap();
    let mut answer = [0; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&answer[n - 4..n], &[10, 0, 0, 2]);
    // Darwin may discard the pending connection when accept fails with
    // EMFILE; recovery promises new admission, not retention of that SYN.
    drop(pending);
    files.clear();
    let mut recovered = TcpStream::connect(addr).await.unwrap();
    ask(&mut recovered, 2).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    for stream in [&mut existing, &mut recovered] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
    DnsServer::new(cached_resolver(1), addr)
        .bind()
        .await
        .unwrap();
    eprintln!("EMFILE: cached TCP/UDP, reload, recovery and cancellation passed");
}
