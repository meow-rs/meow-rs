//! Host-scoped HTTPS processing on a pair of streams already routed by Meow.
mod ca;
mod policy;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod script;
#[cfg(test)]
mod tests;

pub use ca::Authority;
pub use policy::PolicyBuilder;

use anyhow::{ensure, Context, Result};
use boring::ssl::NameType;
use http::{header, HeaderMap, HeaderName, Method, Request, Response};
#[cfg(any(target_os = "macos", target_os = "ios"))]
use http_body_util::BodyExt;
use hyper::body::Incoming;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use script::HttpBody;
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
type HttpBody = Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use meow_common::conn::{ClientStream, HttpsHandler, HttpsPolicy, ProxyConn};
use meow_transport::tls::{ConnectTypedError, TlsConfig, TlsLayer};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BUFFER: usize = 64 * 1024;

struct Processor {
    authority: Arc<Authority>,
    policy: policy::Policy,
    slots: Semaphore,
}

impl PolicyBuilder {
    pub fn build(self, authority: Arc<Authority>) -> Result<HttpsPolicy> {
        let policy = self.compile()?;
        Ok(Some(Arc::new(Processor {
            authority,
            policy,
            slots: Semaphore::new(32),
        })))
    }
}

#[async_trait::async_trait]
impl HttpsHandler for Processor {
    fn matches(&self, host: &str, port: u16) -> bool {
        self.policy.matches(host, port)
    }

    async fn serve(
        &self,
        host: &str,
        port: u16,
        client: &mut dyn ClientStream,
        remote: Box<dyn ProxyConn>,
    ) -> io::Result<()> {
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| io::Error::other("MITM connection limit"))?;
        self.process(host, port, client, remote)
            .await
            .map_err(io::Error::other)
    }
}

impl Processor {
    async fn process(
        &self,
        host: &str,
        port: u16,
        client: &mut dyn ClientStream,
        remote: Box<dyn ProxyConn>,
    ) -> Result<()> {
        ensure!(self.matches(host, port), "host outside MITM policy");
        let (client, upstream) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let acceptor = self.authority.acceptor(host).await?;
            let client = tokio_boring::accept(&acceptor, client)
                .await
                .map_err(|_| anyhow::anyhow!("MITM client TLS handshake failed"))?;
            if let Some(sni) = client.ssl().servername(NameType::HOST_NAME) {
                ensure!(
                    sni.trim_end_matches('.').eq_ignore_ascii_case(host),
                    "MITM SNI mismatch"
                );
            }
            let mut tls = TlsConfig::new(host);
            tls.alpn.push("http/1.1".to_owned());
            tls.additional_roots
                .clone_from(&self.authority.upstream_roots);
            let upstream = TlsLayer::new(&tls)?
                .connect_typed(remote)
                .await
                .map_err(ConnectTypedError::into_transport)
                .context("MITM upstream TLS handshake failed")?;
            Ok::<_, anyhow::Error>((client, upstream))
        })
        .await
        .context("MITM handshake timeout")??;

        let (sender, upstream) = http1::Builder::new()
            .max_buf_size(MAX_BUFFER)
            .handshake(TokioIo::new(upstream))
            .await?;
        let origin = Origin {
            authority: if port == 443 {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            },
            port,
            policy: &self.policy,
            sender: Mutex::new(sender),
        };
        let service = service_fn(|req| origin.forward(req));
        let server = hyper::server::conn::http1::Builder::new()
            .max_buf_size(MAX_BUFFER)
            .serve_connection(TokioIo::new(client), service);
        tokio::pin!(server);
        // Both drivers live inside the tunnel's connection guard. An upstream
        // close still has to drain any response queued for the downstream.
        tokio::select! {
            result = &mut server => result?,
            result = upstream => {
                result?;
                server.as_mut().graceful_shutdown();
                server.await?;
            }
        }
        Ok(())
    }
}

struct Origin<'a> {
    authority: String,
    port: u16,
    policy: &'a policy::Policy,
    sender: Mutex<SendRequest<HttpBody>>,
}

impl Origin<'_> {
    async fn forward(&self, mut request: Request<Incoming>) -> Result<Response<HttpBody>> {
        ensure!(
            request.method() != Method::CONNECT
                && request.uri().authority().is_none()
                && request.uri().scheme().is_none()
                && request.uri().path().starts_with('/'),
            "expected origin-form HTTPS request"
        );
        let mut hosts = request.headers().get_all(header::HOST).iter();
        let host = hosts.next().context("missing Host")?.to_str()?;
        let host = if self.port == 443 {
            host.strip_suffix(":443").unwrap_or(host)
        } else {
            host
        };
        ensure!(
            hosts.next().is_none() && host.eq_ignore_ascii_case(&self.authority),
            "MITM Host mismatch"
        );
        let url = format!("https://{}{}", self.authority, request.uri());
        strip_hop_headers(request.headers_mut())?;
        self.policy.rewrite(&url, false, request.headers_mut())?;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let (request, url, reply) = {
            let mut request = request.map(BodyExt::boxed_unsync);
            let mut url = url;
            let scripts = &self.policy.scripts;
            let id = scripts.request_id();
            if let Some(local) = scripts.request(&mut request, &mut url, &id).await? {
                return Ok(local);
            }
            let reply = scripts.response_hook(&url, &id, &mut request);
            (request, url, reply)
        };
        let mut sender = self.sender.lock().await;
        sender.ready().await?;
        let mut response = sender.send_request(request).await?;
        strip_hop_headers(response.headers_mut())?;
        self.policy.rewrite(&url, true, response.headers_mut())?;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let response = {
            let mut response = response.map(BodyExt::boxed_unsync);
            if let Some(hook) = reply {
                hook.apply(&mut response).await?;
            }
            response
        };
        Ok(response)
    }
}

fn strip_hop_headers(headers: &mut HeaderMap) -> Result<()> {
    ensure!(
        !headers.contains_key(header::UPGRADE),
        "HTTP upgrade unsupported"
    );
    let mut nominated = Vec::new();
    for connection in headers.get_all(header::CONNECTION) {
        for item in connection
            .to_str()?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let name: HeaderName = item.parse()?;
            ensure!(
                !matches!(
                    name,
                    header::HOST | header::CONTENT_LENGTH | header::TRANSFER_ENCODING
                ),
                "invalid connection option"
            );
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
    ] {
        headers.remove(name);
    }
    Ok(())
}
