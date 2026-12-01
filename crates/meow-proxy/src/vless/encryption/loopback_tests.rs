//! Loopback integration tests: the real client handshake against the reference
//! server port over an in-memory duplex. Because both are faithful ports of
//! Xray/mihomo's own `client.go` / `server.go`, a successful bidirectional
//! exchange proves the client's record framing, nonce schedule, BLAKE3
//! contexts, XOR-header masking, and 0-RTT resumption are wire-correct.

use std::sync::Arc;

use base64::Engine;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

use super::client::ClientInstance;
use super::factory::parse_client_encryption;
use super::server::{ServerInstance, ServerKey};

/// Which long-term key type(s) to use for the NFS layer.
enum KeySpec {
    X25519,
    MlKem,
    /// A multi-key relay chain (exercises the `lastCTR`/hash32 path).
    Chain,
}

fn make_keys(spec: &KeySpec) -> Vec<ServerKey> {
    match spec {
        KeySpec::X25519 => vec![ServerKey::new_x25519()],
        KeySpec::MlKem => vec![ServerKey::new_mlkem()],
        KeySpec::Chain => vec![ServerKey::new_x25519(), ServerKey::new_mlkem()],
    }
}

fn client_encryption_string(mode: &str, rtt: &str, keys: &[ServerKey]) -> String {
    let mut parts = vec![
        "mlkem768x25519plus".to_string(),
        mode.to_string(),
        rtt.to_string(),
    ];
    for k in keys {
        parts.push(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(k.public_bytes()));
    }
    parts.join(".")
}

fn xor_mode_of(mode: &str) -> u32 {
    match mode {
        "native" => 0,
        "xorpub" => 1,
        "random" => 2,
        _ => unreachable!(),
    }
}

/// Drive one client→server handshake pair and a full bidirectional exchange.
///
/// The server handshake runs on its own task: in the 0-RTT fast path the client
/// handshake returns *before* sending anything (the clientHello piggybacks on
/// the first data write), so the server can only complete once that first write
/// lands. Awaiting the server task after the initial client write covers both
/// the 1-RTT and 0-RTT timelines.
async fn connect_and_exchange(client: &ClientInstance, server: Arc<ServerInstance>) {
    let (c_raw, s_raw) = duplex(256 * 1024);
    let server_task =
        tokio::spawn(async move { server.handshake(Box::new(s_raw)).await.expect("server") });

    let mut c = client.handshake(Box::new(c_raw)).await.expect("client");

    // First client→server write — this is what flushes a 0-RTT clientHello.
    c.write_all(b"ping from the client").await.unwrap();
    c.flush().await.unwrap();

    let mut s = server_task.await.expect("server task");
    let mut buf = [0u8; 20];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping from the client");

    // server → client
    s.write_all(b"pong back from server").await.unwrap();
    s.flush().await.unwrap();
    let mut buf2 = [0u8; 21];
    c.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"pong back from server");

    // large, multi-record payload client → server
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    c.write_all(&big).await.unwrap();
    c.flush().await.unwrap();
    let mut got = vec![0u8; big.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(got, big, "large payload must round-trip intact");
}

async fn run_case(mode: &str, keys_spec: KeySpec) {
    let keys = make_keys(&keys_spec);
    let enc = client_encryption_string(mode, "1rtt", &keys);
    let client = parse_client_encryption(&enc).unwrap().unwrap();
    let server = Arc::new(ServerInstance::init(keys, xor_mode_of(mode), 0, 0, "").unwrap());

    connect_and_exchange(&client, server).await;
}

#[tokio::test]
async fn native_x25519_1rtt() {
    run_case("native", KeySpec::X25519).await;
}

/// Same handshake over a real socket: `TcpStream` already implements `Stream`
/// via the blanket impl, and a real NIC path adds buffering/segmentation the
/// in-memory duplex never produces.
#[tokio::test]
async fn native_x25519_1rtt_over_tcp() {
    let keys = make_keys(&KeySpec::X25519);
    let enc = client_encryption_string("native", "1rtt", &keys);
    let client = parse_client_encryption(&enc).unwrap().unwrap();
    let server = Arc::new(ServerInstance::init(keys, 0, 0, 0, "").unwrap());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (raw, _) = listener.accept().await.unwrap();
        server.handshake(Box::new(raw)).await.expect("server")
    });
    let c_raw = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut c = client.handshake(Box::new(c_raw)).await.expect("client");

    c.write_all(b"ping over real tcp").await.unwrap();
    c.flush().await.unwrap();
    let mut s = server_task.await.expect("server task");
    let mut buf = [0u8; 18];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping over real tcp");
    s.write_all(b"pong back").await.unwrap();
    s.flush().await.unwrap();
    let mut buf2 = [0u8; 9];
    c.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"pong back");
}

#[tokio::test]
async fn native_mlkem_1rtt() {
    run_case("native", KeySpec::MlKem).await;
}

#[tokio::test]
async fn xorpub_x25519_1rtt() {
    run_case("xorpub", KeySpec::X25519).await;
}

#[tokio::test]
async fn xorpub_mlkem_1rtt() {
    run_case("xorpub", KeySpec::MlKem).await;
}

#[tokio::test]
async fn random_x25519_1rtt() {
    run_case("random", KeySpec::X25519).await;
}

#[tokio::test]
async fn random_mlkem_1rtt() {
    run_case("random", KeySpec::MlKem).await;
}

#[tokio::test]
async fn native_relay_chain_1rtt() {
    run_case("native", KeySpec::Chain).await;
}

#[tokio::test]
async fn random_relay_chain_1rtt() {
    run_case("random", KeySpec::Chain).await;
}

/// 0-RTT resumption: a first 1-RTT handshake seeds the client ticket cache and
/// the server session table; a second dial replays the ticket and skips the
/// round trip. Verified for both `native` and `random` XOR modes.
async fn run_0rtt_case(mode: &str) {
    let keys = make_keys(&KeySpec::X25519);
    let enc = client_encryption_string(mode, "0rtt", &keys);
    let client = parse_client_encryption(&enc).unwrap().unwrap();
    // seconds_from > 0 ⇒ the server hands out a non-expiring resumption ticket.
    let server = Arc::new(ServerInstance::init(keys, xor_mode_of(mode), 600, 0, "").unwrap());

    // First dial: full 1-RTT, seeds the client cache and server session table.
    connect_and_exchange(&client, Arc::clone(&server)).await;

    // Second dial: should take the 0-RTT fast path.
    connect_and_exchange(&client, server).await;
}

#[tokio::test]
async fn native_x25519_0rtt_resumption() {
    run_0rtt_case("native").await;
}

#[tokio::test]
async fn random_x25519_0rtt_resumption() {
    run_0rtt_case("random").await;
}

/// Half-close regression (issue #514 review follow-up): a server-side FIN
/// on the send direction ends the client's record read loop on a clean
/// boundary EOF — but the exchange is only half-closed, so a client still
/// uploading must keep reaching the server. The old supervisor aborted the
/// write task with the read loop, silently dropping the tail of uploads.
#[tokio::test]
async fn server_half_close_keeps_client_upload_alive() {
    let keys = make_keys(&KeySpec::X25519);
    let enc = client_encryption_string("native", "1rtt", &keys);
    let client = parse_client_encryption(&enc).unwrap().unwrap();
    let server = Arc::new(ServerInstance::init(keys, 0, 0, 0, "").unwrap());

    let (c_raw, s_raw) = duplex(256 * 1024);
    let server_task =
        tokio::spawn(async move { server.handshake(Box::new(s_raw)).await.expect("server") });
    let mut c = client.handshake(Box::new(c_raw)).await.expect("client");

    c.write_all(b"ping").await.unwrap();
    c.flush().await.unwrap();
    let mut s = server_task.await.expect("server task");
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // Server half-closes its send direction but keeps reading uploads.
    s.shutdown().await.unwrap();

    // The client observes the half-close on its read direction.
    let mut sink = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(2), c.read_to_end(&mut sink))
        .await
        .expect("client read side must observe the server FIN")
        .unwrap();

    // Give the supervisor a scheduling slice: under the buggy version it
    // aborts the write task as soon as the read loop ends.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // A post-FIN upload must still reach the server.
    c.write_all(b"post-fin upload").await.unwrap();
    c.flush().await.unwrap();
    let mut got = [0u8; 15];
    tokio::time::timeout(std::time::Duration::from_secs(2), s.read_exact(&mut got))
        .await
        .expect("server must keep receiving uploads after its own FIN")
        .unwrap();
    assert_eq!(&got, b"post-fin upload");
}

/// Relay-chain regression: the VLESS Encryption record relay rides on an
/// accept-semantics transport — the fast SS codec, exactly the shape of a
/// SS/TCP first hop chained into a VLESS Encryption next hop. Such a
/// transport reports a write accepted while part of the ciphertext is
/// still connection-owned backlog, so "the write task finished
/// `write_all`" does not mean the record reached the wire: when the wire
/// then fills, the tail strands in the codec backlog with only the write
/// task's waker registered for writability.
///
/// Chain of the production deadlock: the read task is already parked on
/// inbound, the final request record is accepted under backpressure, and
/// the write task then returns to waiting for the next plaintext chunk.
/// When the peer later frees capacity, the writability wake reaches the
/// write task — but it re-polls only the plaintext read, and nothing
/// else ever drives the codec backlog. The peer waits for the complete
/// record before responding, so both sides park forever. The write task
/// must drive the transport flush to completion or real backpressure
/// *before* going back to wait for plaintext — the same contract the
/// VMess body writer already keeps (`write_record` ends in `flush`).
#[cfg(feature = "ss")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_task_drains_ciphertext_tail_when_writability_returns() {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    use shadowsocks::config::ServerType;
    use shadowsocks::context::Context as SsContext;
    use shadowsocks::crypto::CipherKind;
    use shadowsocks::relay::Address;
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    use super::aead::Aead;
    use super::client::{spawn_relay, DataPhase};
    use crate::shadowsocks_fast::{SsFastServerStream, SsFastStream};

    const SS_KEY: &[u8] = b"bench-ss-pw-1234";
    /// Small enough that one maximum-size record cannot drain in one go.
    const WIRE_CAP: usize = 2048;
    /// Exactly one maximum-size record read (`MAX_CHUNK`), so the write
    /// task frames the whole request into a single record.
    const REQ_LEN: usize = 8192;
    const RESPONSE: &[u8] = b"complete-record-response";

    /// Count wire writes that backpressured — proof the test actually
    /// stranded a ciphertext tail in the codec backlog rather than
    /// slipping everything through an unfilled pipe — and wire reads that
    /// backpressured, proving the read task reached its park point.
    struct PendProbe {
        inner: DuplexStream,
        pends: Arc<AtomicUsize>,
        read_pends: Arc<AtomicUsize>,
    }

    impl AsyncRead for PendProbe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let r = Pin::new(&mut self.inner).poll_read(cx, buf);
            if r.is_pending() {
                self.read_pends.fetch_add(1, Ordering::SeqCst);
            }
            r
        }
    }

    impl AsyncWrite for PendProbe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let r = Pin::new(&mut self.inner).poll_write(cx, buf);
            if r.is_pending() {
                self.pends.fetch_add(1, Ordering::SeqCst);
            }
            r
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// A bare relay data phase with matching counter-direction keys —
    /// the handshake is irrelevant here; the deadlock lives entirely in
    /// the record relay's write path.
    fn data_phase(write_ctx: &[u8], read_ctx: &[u8], key: &[u8]) -> DataPhase {
        DataPhase {
            aead: Aead::new(write_ctx, key, true),
            peer_aead: Some(Aead::new(read_ctx, key, true)),
            united_key: key.to_vec(),
            use_aes: true,
            pre_write: Vec::new(),
            peer_padding_len: 0,
            write_ctr: None,
            read_ctr: None,
            xor: false,
            reset_cache: None,
        }
    }

    let kind = CipherKind::AES_128_GCM;
    let (c_wire, s_wire) = duplex(WIRE_CAP);
    let pends = Arc::new(AtomicUsize::new(0));
    let read_pends = Arc::new(AtomicUsize::new(0));
    let probe = PendProbe {
        inner: c_wire,
        pends: Arc::clone(&pends),
        read_pends: Arc::clone(&read_pends),
    };
    let ctx_c = SsContext::new_shared(ServerType::Local);
    let addr = Address::SocketAddress("127.0.0.1:8388".parse().unwrap());
    let mut salt = vec![0u8; kind.salt_len()];
    ctx_c.generate_nonce(kind, &mut salt, true);
    let ss_client = SsFastStream::new(probe, kind, SS_KEY, &salt, ctx_c, &addr);
    let mut c = spawn_relay(
        Box::new(ss_client),
        data_phase(b"test-c2s", b"test-s2c", b"test-united-key"),
    );

    // The read task must park on inbound *before* any write — the
    // production ordering, and the discriminating one: a first entry into
    // the codec's read path after the tail exists would itself drive the
    // drain, so a write-less flush implementation could still pass. No
    // backpressure exists yet, so that first entry necessarily ends in a
    // wire-read park; waiting for it is exact where yields only made the
    // ordering likely.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while read_pends.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("read task never parked on inbound before the first write");

    // One maximum-size plaintext write: framed as a single record, sealed
    // into the SS codec in one batch, reported accepted long before the
    // wire could take it. The wire (2048 bytes) fills and the tail stays
    // connection-owned inside the codec.
    let request: Vec<u8> = (0..REQ_LEN).map(|i| (i % 251) as u8).collect();
    c.write_all(&request)
        .await
        .expect("plaintext write accepted into the relay duplex");

    // Wait until the wire actually backpressured — without this gate the
    // test cannot tell a stranded tail from an unfilled pipe.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while pends.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("wire never backpressured: the test failed to strand a ciphertext tail");

    // Release lower-layer write capacity — and nothing else. In
    // particular no further plaintext is written, so the write task has
    // no reason of its own to revisit the transport. The server end
    // starts draining only now: it consumes the SS handshake, reads the
    // complete request record, and answers it.
    let server = tokio::spawn(async move {
        let ctx_s = SsContext::new_shared(ServerType::Server);
        let mut ss_server = SsFastServerStream::new(s_wire, kind, SS_KEY, ctx_s);
        ss_server.handshake().await.expect("ss server handshake");
        let mut s = spawn_relay(
            Box::new(ss_server),
            data_phase(b"test-s2c", b"test-c2s", b"test-united-key"),
        );
        let mut got = vec![0u8; REQ_LEN];
        s.read_exact(&mut got)
            .await
            .expect("server must receive the complete record");
        assert_eq!(got, request, "request plaintext must survive the chain");
        s.write_all(RESPONSE).await.expect("server writes response");
        // Graceful close waits for the server write task to put the
        // response on the wire before this endpoint drops.
        s.shutdown().await.expect("server response drained");
    });

    let mut resp = vec![0u8; RESPONSE.len()];
    tokio::time::timeout(std::time::Duration::from_secs(3), c.read_exact(&mut resp))
        .await
        .expect(
            "response never arrived: the ciphertext tail stranded in the codec \
             backlog with no driver after writability returned",
        )
        .expect("client read response");
    assert_eq!(resp, RESPONSE);
    server.await.expect("server task");
}
