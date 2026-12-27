use super::Client;
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use meow_common::{AdapterType, Metadata};
use meow_transport::tls::{TlsConfig, TlsLayer};
use meow_transport::{Stream, Transport};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use url::Url;

const MAX_IDLE: usize = 16;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Connection {
    origin: String,
    policy: String,
    sender: http1::SendRequest<Full<Bytes>>,
    driver: JoinHandle<()>,
    reusable: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // A timed-out or partially read exchange must close its driver too.
        self.driver.abort();
    }
}

#[derive(Default)]
struct Idle {
    entries: VecDeque<(Instant, Connection)>,
    pruning: bool,
}

#[derive(Default)]
pub(super) struct Pool(Arc<Mutex<Idle>>);

impl Pool {
    fn take(&self, origin: &str, policy: &str) -> Option<Connection> {
        let mut idle = self.0.lock();
        let index = idle.entries.iter().rposition(|(expires, conn)| {
            *expires > Instant::now() && conn.origin == origin && conn.policy == policy
        })?;
        Some(idle.entries.remove(index)?.1)
    }

    pub(super) fn release(&self, connection: Connection) {
        if !connection.reusable || connection.sender.is_closed() {
            return;
        }
        let mut idle = self.0.lock();
        if idle.entries.len() >= MAX_IDLE {
            idle.entries.pop_front();
        }
        idle.entries
            .push_back((Instant::now() + IDLE_TIMEOUT, connection));
        if idle.pruning {
            return;
        }
        idle.pruning = true;
        let pool = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            loop {
                let next = {
                    let Some(pool) = pool.upgrade() else { return };
                    let mut idle = pool.lock();
                    idle.entries.retain(|(expires, conn)| {
                        *expires > Instant::now() && !conn.sender.is_closed()
                    });
                    let Some((expires, _)) = idle.entries.front() else {
                        idle.pruning = false;
                        return;
                    };
                    *expires
                };
                tokio::time::sleep_until(next.into()).await;
            }
        });
    }
}

impl Client {
    pub(super) async fn send(
        &self,
        url: &Url,
        origin: &str,
        policy: &str,
        mut request: Request<Full<Bytes>>,
        deadline: Instant,
    ) -> Result<(Response<Incoming>, Connection)> {
        ensure!(Instant::now() < deadline, "script HTTP deadline exceeded");
        if let Some(mut connection) = self.pool.take(origin, policy) {
            if connection.sender.ready().await.is_ok() {
                ensure!(Instant::now() < deadline, "script HTTP deadline exceeded");
                match connection.sender.try_send_request(request).await {
                    Ok(response) => return Ok((response, connection)),
                    // Hyper returns the request only if it was never sent.
                    Err(mut error) => {
                        request = error
                            .take_message()
                            .context("script HTTP connection failed")?;
                    }
                }
            }
        }
        let host = url
            .host_str()
            .context("missing script HTTP host")?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port = url.port_or_known_default().context("missing port")?;
        let mut reusable = true;
        let mut stream: Box<dyn Stream> = if let Some(proxy) = self.proxies.get(policy) {
            // A group or chained dialer can change its selected outbound
            // without a profile reload. A fresh dial observes that choice.
            reusable = !proxy.has_configured_dialer()
                && !matches!(
                    proxy.adapter_type(),
                    AdapterType::Selector
                        | AdapterType::UrlTest
                        | AdapterType::Fallback
                        | AdapterType::LoadBalance
                        | AdapterType::Relay
                );
            let mut metadata = Metadata {
                dst_port: port,
                internal: true,
                local_origin: true,
                ..Metadata::default()
            };
            if let Ok(ip) = host.parse() {
                metadata.dst_ip = Some(ip);
            } else {
                metadata.host = host.into();
            }
            Box::new(proxy.dial_tcp(&metadata).await?)
        } else {
            // Standalone script fixtures have no profile resolver or adapters.
            ensure!(policy == "DIRECT", "unknown script policy");
            Box::new(meow_common::connect_tcp_host(host, port).await?)
        };
        if url.scheme() == "https" {
            let mut tls = TlsConfig::new(host);
            tls.alpn.push("http/1.1".to_owned());
            tls.additional_roots.clone_from(&self.roots);
            stream = TlsLayer::with_system_roots(&tls)?.connect(stream).await?;
        }
        let (sender, driver) = http1::handshake(TokioIo::new(stream)).await?;
        let mut connection = Connection {
            origin: origin.to_owned(),
            policy: policy.to_owned(),
            sender,
            driver: tokio::spawn(async move {
                let _ = driver.await;
            }),
            reusable,
        };
        ensure!(Instant::now() < deadline, "script HTTP deadline exceeded");
        let response = connection.sender.send_request(request).await?;
        Ok((response, connection))
    }
}
