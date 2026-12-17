use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const SMALL_BUF_SIZE: usize = 4 * 1024;
const BULK_BUF_SIZE: usize = 128 * 1024;
/// Promote a connection from the stack buffer to the heap bulk buffer once it
/// has echoed past this threshold. Keeps 10,000-conn idle, 1-byte latency, and
/// conn-rate tasks free of per-connection heap buffers while removing
/// `tokio::io::copy`'s 8 KiB syscall ceiling on 1 MB / 64 MB bulk transfers.
const BULK_PROMOTE_BYTES: usize = 8 * 1024;

async fn echo_conn(mut stream: TcpStream) {
    let mut small = [0u8; SMALL_BUF_SIZE];
    let mut echoed = 0usize;
    loop {
        let Ok(n) = stream.read(&mut small).await else {
            return;
        };
        if n == 0 {
            let _ = stream.shutdown().await;
            return;
        }
        if stream.write_all(&small[..n]).await.is_err() {
            return;
        }
        echoed += n;
        if echoed >= BULK_PROMOTE_BYTES {
            break;
        }
    }

    let mut bulk = vec![0u8; BULK_BUF_SIZE];
    loop {
        let Ok(n) = stream.read(&mut bulk).await else {
            return;
        };
        if n == 0 {
            let _ = stream.shutdown().await;
            return;
        }
        if stream.write_all(&bulk[..n]).await.is_err() {
            return;
        }
    }
}

pub async fn start_echo_server() -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
    start_echo_server_on("127.0.0.1:0".parse()?).await
}

/// Same echo server bound to a specific address — the reload workload's
/// datapath probe needs a fixed port the benchmark configs can name in a
/// `DST-PORT` rule.
pub async fn start_echo_server_on(
    addr: SocketAddr,
) -> anyhow::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                // A persistent accept error (e.g. EMFILE when the harness
                // process itself is near its fd cap) would otherwise turn
                // this into a hot spin burning a worker thread's CPU
                // during the measurement window.
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            };
            // The echo endpoint must return each available chunk promptly.
            // Nagle on this socket introduced ~235 ms tail stalls on macOS
            // loopback, dwarfing the proxy's actual transfer time (#746).
            if let Err(error) = stream.set_nodelay(true) {
                eprintln!("echo server TCP_NODELAY failed: {error}");
                continue;
            }
            tokio::spawn(echo_conn(stream));
        }
    });

    Ok((addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn echo_server_handles_small_bulk_promotion_and_half_close() {
        let (addr, handle) = start_echo_server().await.unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.set_nodelay(true).unwrap();

        // Pre-promotion 1-byte probe (latency / sync_tunnel_ready path).
        stream.write_all(&[0x5A]).await.unwrap();
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await.unwrap();
        assert_eq!(ack[0], 0x5A);

        // Bulk transfer crossing BULK_PROMOTE_BYTES into BULK_BUF_SIZE.
        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let (mut rd, mut wr) = stream.into_split();
        let writer = tokio::spawn(async move {
            wr.write_all(&payload).await.unwrap();
            wr.shutdown().await.unwrap();
        });

        let mut received = Vec::with_capacity(expected.len());
        rd.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();
        assert_eq!(received, expected);

        handle.abort();
        let _ = handle.await;
    }
}
