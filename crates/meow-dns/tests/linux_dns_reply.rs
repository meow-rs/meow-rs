//! A standalone integration test because the optional answer hook is process-wide.
#![cfg(target_os = "linux")]

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_dns::{answer_hook, DnsServer, Resolver};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

fn query(name: &str, id: u16) -> Vec<u8> {
    let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
    msg.add_query(Query::query(name.parse().unwrap(), RecordType::A));
    msg.to_bytes().unwrap()
}

struct Hook(AtomicUsize);

impl answer_hook::AnswerHook for Hook {
    fn on_answer(&self, domain: &str, _: IpAddr, _: Duration) {
        if domain == "hook.test" {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

async fn expect_reply(client: &UdpSocket, server: SocketAddr, id: u16) {
    let mut response = [0; 512];
    let (n, peer) = timeout(Duration::from_secs(3), client.recv_from(&mut response))
        .await
        .expect("no DNS reply")
        .unwrap();
    assert_eq!(
        peer, server,
        "response must use the queried resolver address and port"
    );
    let msg = Message::from_bytes(&response[..n]).unwrap();
    assert_eq!(msg.metadata.id, id);
    assert_eq!(msg.metadata.message_type, MessageType::Response);
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    assert_eq!(msg.answers.len(), 1);
    assert_eq!(msg.answers[0].data, RData::A("10.0.0.7".parse().unwrap()));
}

async fn exercise(listen: &str, source: &str, first: &str, second: &str) {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = Arc::new(Resolver::new(
        vec![upstream.local_addr().unwrap()],
        Vec::new(),
        meow_common::DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        true,
    ));
    for name in ["cached.test", "hook.test"] {
        resolver.preload_cache(
            name,
            &["10.0.0.7".parse().unwrap()],
            Duration::from_secs(300),
        );
    }
    let bound = DnsServer::new(resolver, listen.parse().unwrap())
        .bind()
        .await
        .unwrap();
    let port = bound.local_addr().unwrap().port();
    let target = |ip: &str| SocketAddr::new(ip.parse().unwrap(), port);
    let server = tokio::spawn(bound.run());
    let client = UdpSocket::bind(SocketAddr::new(source.parse().unwrap(), 0))
        .await
        .unwrap();

    // Delay an upstream lookup while the same client sends other requests to
    // another local address. Socket-global or peer-keyed state would race.
    client
        .send_to(&query("pending.test", 1), target(first))
        .await
        .unwrap();
    let mut request = [0; 512];
    let (n, waiter) = timeout(Duration::from_secs(3), upstream.recv_from(&mut request))
        .await
        .expect("upstream query")
        .unwrap();
    client
        .send_to(&query("cached.test", 2), target(second))
        .await
        .unwrap();
    expect_reply(&client, target(second), 2).await;

    let hook = Arc::new(Hook(AtomicUsize::new(0)));
    answer_hook::install(Some(Arc::clone(&hook) as Arc<dyn answer_hook::AnswerHook>));
    client
        .send_to(&query("hook.test", 3), target(second))
        .await
        .unwrap();
    expect_reply(&client, target(second), 3).await;
    assert_eq!(hook.0.load(Ordering::SeqCst), 1);
    answer_hook::install(None);

    let mut response = Message::from_bytes(&request[..n]).unwrap();
    response.metadata.message_type = MessageType::Response;
    response.add_answer(Record::from_rdata(
        response.queries[0].name.clone(),
        60,
        RData::A("10.0.0.7".parse().unwrap()),
    ));
    upstream
        .send_to(&response.to_bytes().unwrap(), waiter)
        .await
        .unwrap();
    expect_reply(&client, target(first), 1).await;
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

#[tokio::test]
async fn wildcard_udp_replies_use_the_local_address_of_each_query() {
    exercise("0.0.0.0:0", "127.0.0.1", "127.0.0.2", "127.0.0.3").await;
    exercise("[::]:0", "::1", "::1", "::1").await;
    // Linux's default dual-stack wildcard also serves IPv4-mapped peers.
    if std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only").is_ok_and(|s| s.trim() == "0") {
        exercise("[::]:0", "127.0.0.1", "127.0.0.3", "127.0.0.2").await;
    }
    // In an isolated network namespace, give lo fd00::{1,2} and 2001:db8::{1,2}
    // as /128s with nodad before enabling the multi-address cases.
    if std::env::var_os("MEOW_DNS_TEST_MULTIPLE_IPV6").is_some() {
        exercise("[::]:0", "fd00::2", "2001:db8::1", "fd00::1").await;
        exercise("[::]:0", "2001:db8::2", "fd00::1", "2001:db8::1").await;
    }
}
