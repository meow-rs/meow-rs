use super::{handle_tcp_flow, sniff_first_payload, PREVIOUS_CORE};
use crate::sniffer::{tests::build_client_hello, SnifferRuntime};
use futures::{SinkExt, StreamExt};
use meow_common::{
    AdapterType, MeowError, Metadata, ProxyAdapter, ProxyConn, ProxyHealth, ProxyPacketConn,
};
use meow_config::proxy_parser::WrappedProxy;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::timeout;

struct Recorder {
    name: &'static str,
    health: ProxyHealth,
    hits: mpsc::Sender<(&'static str, Metadata)>,
}

#[async_trait::async_trait]
impl ProxyAdapter for Recorder {
    fn name(&self) -> &str {
        self.name
    }
    fn adapter_type(&self) -> AdapterType {
        AdapterType::Http
    }
    fn addr(&self) -> &str {
        ""
    }
    fn support_udp(&self) -> bool {
        false
    }
    fn health(&self) -> &ProxyHealth {
        &self.health
    }
    async fn dial_tcp(&self, meta: &Metadata) -> meow_common::Result<Box<dyn ProxyConn>> {
        self.hits.send((self.name, meta.clone())).await.unwrap();
        Err(MeowError::NotSupported("recorded".into()))
    }
    async fn dial_udp(&self, _: &Metadata) -> meow_common::Result<Box<dyn ProxyPacketConn>> {
        unreachable!()
    }
}

// lwIP's TUN ingress accepts zero checksums. Use a documentation address
// outside the fake-IP pool so unnamed-flow recovery cannot mask a missed sniff.
fn segment(seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(40 + data.len() as u16).to_be_bytes());
    packet[8..10].copy_from_slice(&[64, 6]);
    packet[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
    packet[20..22].copy_from_slice(&40000u16.to_be_bytes());
    packet[22..24].copy_from_slice(&443u16.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[28..32].copy_from_slice(&ack.to_be_bytes());
    packet[32..36].copy_from_slice(&[0x50, flags, 0xff, 0xff]);
    packet.extend_from_slice(data);
    packet
}

const BOTH: &str = "TLS: {ports: [443]}, HTTP: {ports: [443]}";
const RANGE: &str = "HTTP: {ports: [1-65535]}, TLS: {ports: [1-65535]}";
const HTTP: &[u8] = b"GET / HTTP/1.1\r\nHost: www.video.test\r\n\r\n";

async fn check_flow(ports: &str, payload: &[u8], split: usize, host: &str) {
    let yaml = format!(
        r#"
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: true
  timeout: 3000
  sniff: {{{ports}}}
proxies:
  - {{name: A, type: http, server: 127.0.0.1, port: 80}}
  - {{name: B, type: http, server: 127.0.0.1, port: 80}}
rules:
  - DOMAIN-SUFFIX,video.test,A
  - MATCH,B
"#
    );
    let mut cfg = meow_config::load_config_from_str(&yaml).await.unwrap();
    let rt = SnifferRuntime::new(cfg.sniffer);
    let tunnel = meow_tunnel::Tunnel::new(cfg.dns.resolver);
    let (hits, mut recorded) = mpsc::channel(1);
    for name in ["A", "B"] {
        let recorder = Recorder {
            name,
            health: ProxyHealth::new(),
            hits: hits.clone(),
        };
        cfg.proxies
            .insert(name.into(), Arc::new(WrappedProxy::new(Box::new(recorder))));
    }
    tunnel.update_proxies(cfg.proxies, cfg.dialer_registry);
    tunnel.update_rules(cfg.rules);

    let mut previous = PREVIOUS_CORE.lock().await;
    if let Some(done) = previous.as_mut() {
        done.wait_for(|done| *done).await.unwrap();
    }
    let (mut stack, mut listener, udp) = lwip::NetStack::new().unwrap();
    let mut done = stack.core_done();
    *previous = Some(done.clone());
    drop(previous);

    let (route, meta) = timeout(Duration::from_secs(2), async {
        stack.send(segment(1, 0, 2, &[])).await.unwrap();
        let syn_ack = stack.next().await.unwrap().unwrap();
        let tcp = usize::from(syn_ack[0] & 15) * 4;
        assert_eq!(syn_ack[tcp + 13] & 0x12, 0x12);
        let ack = u32::from_be_bytes(syn_ack[tcp + 4..tcp + 8].try_into().unwrap()).wrapping_add(1);
        stack.send(segment(2, ack, 0x10, &[])).await.unwrap();
        let (mut stream, src, dst) = listener.next().await.unwrap();
        let (first, rest) = payload.split_at(split);
        stack.send(segment(2, ack, 0x18, first)).await.unwrap();
        let prefix = sniff_first_payload(&mut stream).await.unwrap();
        assert_eq!(prefix, first);
        let flow = tokio::spawn({
            let tunnel = tunnel.clone();
            async move {
                handle_tcp_flow(tunnel, stream, prefix, src, dst, "tun", Some(&rt), None).await;
            }
        });
        if !rest.is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
            stack
                .send(segment(2 + split as u32, ack, 0x18, rest))
                .await
                .unwrap();
        }

        flow.await.unwrap();
        recorded.recv().await.unwrap()
    })
    .await
    .expect("flow should route before the configurable TLS timeout");
    drop((stack, listener, udp));
    done.wait_for(|done| *done).await.unwrap();
    assert_eq!(route, if host.is_empty() { "B" } else { "A" });
    assert_eq!(meta.host, host);
    assert_eq!(meta.sniff_host, host);
}

#[tokio::test]
async fn overlap_whole_tls() {
    let hello = build_client_hello("cdn.video.test");
    check_flow(BOTH, &hello, hello.len(), "cdn.video.test").await;
}

#[tokio::test]
async fn overlap_split_tls_range_http_first() {
    let hello = build_client_hello("cdn.video.test");
    check_flow(RANGE, &hello, 3, "cdn.video.test").await;
}

#[tokio::test]
async fn overlap_http() {
    check_flow(BOTH, HTTP, HTTP.len(), "www.video.test").await;
}

#[tokio::test]
async fn single_protocol_ports() {
    let tls = "TLS: {ports: [443]}, HTTP: {ports: [80]}";
    let http = "TLS: {ports: [8443]}, HTTP: {ports: [443]}";
    let hello = build_client_hello("cdn.video.test");
    check_flow(tls, &hello, 3, "cdn.video.test").await;
    check_flow(tls, HTTP, HTTP.len(), "").await;
    check_flow(http, HTTP, HTTP.len(), "www.video.test").await;
    check_flow(http, &[0x16], 1, "").await;
}
