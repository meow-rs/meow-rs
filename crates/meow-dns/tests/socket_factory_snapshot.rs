// The factory can be installed only once per process, so this test has its
// own integration binary and runs independently of other DNS tests.
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::RecordType;
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_dns::{
    set_socket_factory, update_system_nameservers, ClientError, DnsClient, NameServerUrl, Resolver,
    SocketFactory,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct RejectTcp;

impl SocketFactory for RejectTcp {
    fn bind_udp(&self) -> Pin<Box<dyn Future<Output = io::Result<UdpSocket>> + Send + '_>> {
        panic!("loopback UDP must bypass the factory")
    }

    fn connect_tcp(
        &self,
        _: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send + '_>> {
        Box::pin(async { Err(io::Error::other("new factory rejected TCP")) })
    }
}

async fn bind_dual_loopback() -> (TcpListener, UdpSocket, SocketAddr) {
    let mut last_err = None;
    for attempt in 0..32u32 {
        let pair = if attempt % 2 == 0 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = udp.local_addr().unwrap();
            TcpListener::bind(addr).await.map(|tcp| (tcp, udp, addr))
        } else {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = tcp.local_addr().unwrap();
            UdpSocket::bind(addr).await.map(|udp| (tcp, udp, addr))
        };
        match pair {
            Ok(bound) => return bound,
            Err(e) => last_err = Some(e),
        }
    }
    panic!(
        "failed to bind dual TCP/UDP loopback port: {}",
        last_err.unwrap()
    );
}

#[tokio::test]
async fn udp_fallback_keeps_factory_from_start_of_exchange() {
    let (tcp, udp, addr) = bind_dual_loopback().await;
    update_system_nameservers(Some(vec![addr]));
    let direct = DnsClient::udp(addr);
    let system = Resolver::build_single_resolver(&NameServerUrl::System, &Default::default());

    let recv_query = || async {
        let mut buf = [0; 512];
        let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
        let mut response = Message::from_bytes(&buf[..n]).unwrap();
        response.metadata.message_type = MessageType::Response;
        response.metadata.truncation = true;
        (response.to_bytes().unwrap(), peer)
    };
    let udp_server = async {
        // Install only after both clients have sent their first query.
        let pending = [recv_query().await, recv_query().await];
        assert!(set_socket_factory(Arc::new(RejectTcp)).is_ok());
        for (response, peer) in pending {
            udp.send_to(&response, peer).await.unwrap();
        }
        let (response, peer) = recv_query().await;
        udp.send_to(&response, peer).await.unwrap();
    };
    let tcp_server = async {
        for _ in 0..2 {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut wire = vec![0; usize::from(len)];
            stream.read_exact(&mut wire).await.unwrap();
            let mut response = Message::from_bytes(&wire).unwrap();
            response.metadata.message_type = MessageType::Response;
            let wire = response.to_bytes().unwrap();
            stream
                .write_u16(u16::try_from(wire.len()).unwrap())
                .await
                .unwrap();
            stream.write_all(&wire).await.unwrap();
        }
    };
    let queries = async {
        let (direct_reply, system_reply) = tokio::join!(
            direct.query("direct.example", RecordType::A),
            system.query("system.example", RecordType::A),
        );
        let both_complete = [&direct_reply, &system_reply]
            .into_iter()
            .all(|reply| reply.as_ref().is_ok_and(|r| !r.metadata.truncation));
        assert!(
            both_complete,
            "fallback must keep the original factory: direct={direct_reply:?}, system={system_reply:?}",
        );
        let later = direct.query("later.example", RecordType::A).await;
        assert!(
            matches!(later, Err(ClientError::Io(error)) if error.to_string() == "new factory rejected TCP")
        );
    };

    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(udp_server, tcp_server, queries);
    })
    .await
    .expect("loopback DNS exchange timed out");
}
