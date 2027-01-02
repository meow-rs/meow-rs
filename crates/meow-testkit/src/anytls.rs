use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use meow_transport::anytls::uot::{
    self, encode_uot_packet_from, encode_uot_packet_simple, read_socks_addr, read_uot_addr,
    read_uot_packet, read_uot_request, UotAddr,
};
use meow_transport::anytls::{
    authenticate_client, hash_password, AnyTlsError, Command, Frame, PaddingFactory, Result,
    Session, Stream, StreamIo, StringMap,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

pub struct LoopbackAnytlsServer {
    password_hash: [u8; 32],
    tls_acceptor: Arc<TlsAcceptor>,
    padding: Arc<PaddingFactory>,
    server_settings: Option<StringMap>,
}

impl LoopbackAnytlsServer {
    pub fn new(
        password: &str,
        tls_acceptor: Arc<TlsAcceptor>,
        padding: Arc<PaddingFactory>,
        server_settings: Option<StringMap>,
    ) -> Self {
        Self {
            password_hash: hash_password(password),
            tls_acceptor,
            padding,
            server_settings,
        }
    }

    pub async fn serve(&self, listener: TcpListener) -> Result<()> {
        loop {
            let (tcp, _) = listener.accept().await?;
            let _ = tcp.set_nodelay(true);
            let acceptor = Arc::clone(&self.tls_acceptor);
            let password_hash = self.password_hash;
            let padding = Arc::clone(&self.padding);
            let settings = self.server_settings.clone();
            tokio::spawn(async move {
                let _ = handle_conn(tcp, acceptor, password_hash, padding, settings).await;
            });
        }
    }
}

struct StreamCloseGuard(Arc<Stream>);

impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

async fn handle_conn(
    tcp: TcpStream,
    acceptor: Arc<TlsAcceptor>,
    password_hash: [u8; 32],
    padding: Arc<PaddingFactory>,
    server_settings: Option<StringMap>,
) -> Result<()> {
    let tls = acceptor
        .accept(tcp)
        .await
        .map_err(|e| AnyTlsError::Tls(format!("TLS handshake failed: {e}")))?;
    let (mut reader, writer) = tokio::io::split(tls);
    authenticate_client(&mut reader, &password_hash, &padding).await?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<Arc<Stream>>(Session::STREAM_ACCEPT_QUEUE);
    let mut sess = Session::new_server(reader, writer, padding);
    sess.set_server_settings(server_settings);
    sess.set_stream_callback(tx);
    let session = Arc::new(sess);

    let slots = Arc::new(Semaphore::new(Session::STREAM_ACCEPT_QUEUE));
    let dispatch_sess = Arc::clone(&session);
    let dispatch_slots = Arc::clone(&slots);
    let dispatcher = tokio::spawn(async move {
        while let Some(stream) = rx.recv().await {
            let Ok(permit) = Arc::clone(&dispatch_slots).acquire_owned().await else {
                break;
            };
            let s_ref = Arc::clone(&dispatch_sess);
            tokio::spawn(async move {
                let _permit = permit;
                let _guard = StreamCloseGuard(Arc::clone(&stream));
                let _ = handle_stream(stream, s_ref).await;
            });
        }
    });

    session.run_server().await;
    let _ = session.close().await;
    dispatcher.abort();
    Ok(())
}

async fn resolve_target(addr: &UotAddr) -> io::Result<SocketAddr> {
    match addr {
        UotAddr::Ip(sa) => Ok(*sa),
        UotAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no resolved address")),
    }
}

async fn handle_stream(stream: Arc<Stream>, session: Arc<Session>) -> Result<()> {
    let mut io = StreamIo::new(Arc::clone(&stream));
    let dest = match io.try_read_socks_addr()? {
        Some(d) => d,
        None => read_socks_addr(&mut io).await?,
    };

    if dest.is_uot_rejected() {
        return Ok(());
    }
    if dest.is_uot_v2() {
        session.enqueue_handshake_success(&stream).await?;
        return handle_uot_v2(stream, io).await;
    }

    let target = match resolve_target(&dest).await {
        Ok(sa) => sa,
        Err(e) => {
            if session.peer_version() >= 2 {
                let _ = session
                    .write_control_frame(Frame::with_data(
                        Command::SynAck,
                        stream.id(),
                        Bytes::from(e.to_string()),
                    ))
                    .await;
            }
            return Err(AnyTlsError::Io(e));
        }
    };

    let upstream = match TcpStream::connect(target).await {
        Ok(s) => {
            let _ = s.set_nodelay(true);
            s
        }
        Err(e) => {
            if session.peer_version() >= 2 {
                let _ = session
                    .write_control_frame(Frame::with_data(
                        Command::SynAck,
                        stream.id(),
                        Bytes::from(e.to_string()),
                    ))
                    .await;
            }
            return Err(AnyTlsError::Io(e));
        }
    };

    session.enqueue_handshake_success(&stream).await?;

    let (mut up_r, mut up_w) = upstream.into_split();
    let (mut st_r, mut st_w) = io.into_split();

    let c2s = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = st_r.read(&mut buf).await?;
            if n == 0 {
                let _ = up_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            up_w.write_all(&buf[..n]).await?;
        }
    };
    let s2c = async {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = up_r.read(&mut buf).await?;
            if n == 0 {
                let _ = st_w.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            st_w.write_all(&buf[..n]).await?;
            st_w.flush().await?;
        }
    };
    let _ = tokio::try_join!(c2s, s2c);
    Ok(())
}

async fn bind_matching_udp(hint: Option<SocketAddr>) -> io::Result<UdpSocket> {
    let bind_addr = match hint {
        Some(SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };
    UdpSocket::bind(bind_addr).await
}

async fn handle_uot_v2(stream: Arc<Stream>, mut io: StreamIo) -> Result<()> {
    let (is_connect, connect_dest) = read_uot_request(&mut io).await?;
    let fixed_target = match connect_dest {
        Some(ref addr) => Some(resolve_target(addr).await?),
        None => None,
    };

    let udp = Arc::new(bind_matching_udp(fixed_target).await?);
    if let Some(target) = fixed_target {
        udp.connect(target).await?;
    }

    let (mut st_r, _st_w) = io.into_split();
    let udp_rx = Arc::clone(&udp);
    let stream_tx = Arc::clone(&stream);
    let recv_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let encoded = if is_connect {
                let Ok(n) = udp_rx.recv(&mut buf).await else {
                    break;
                };
                encode_uot_packet_simple(&buf[..n])
            } else {
                let Ok((n, src)) = udp_rx.recv_from(&mut buf).await else {
                    break;
                };
                encode_uot_packet_from(&buf[..n], &src)
            };
            let Ok(frame) = encoded else {
                break;
            };
            if stream_tx.send_data(frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        if is_connect {
            match read_uot_packet(&mut st_r).await {
                Ok(pkt) => {
                    let _ = udp.send(&pkt).await;
                }
                Err(e) if uot::is_eof(&e) => break,
                Err(e) => {
                    recv_task.abort();
                    return Err(e);
                }
            }
        } else {
            let dst = match read_uot_addr(&mut st_r).await {
                Ok(a) => a,
                Err(e) if uot::is_eof(&e) => break,
                Err(e) => {
                    recv_task.abort();
                    return Err(e);
                }
            };
            let pkt = match read_uot_packet(&mut st_r).await {
                Ok(p) => p,
                Err(e) if uot::is_eof(&e) => break,
                Err(e) => {
                    recv_task.abort();
                    return Err(e);
                }
            };
            if let Ok(target) = resolve_target(&dst).await {
                let _ = udp.send_to(&pkt, target).await;
            }
        }
    }

    recv_task.abort();
    Ok(())
}
