//! Host-scoped HTTPS processing on a pair of streams already routed by Meow.
mod ca;
#[cfg(feature = "http-capture")]
mod capture;
#[cfg(feature = "http-capture")]
use meow_common::capture::Stage;
mod diagnostics;
mod policy;
#[cfg(all(
    feature = "scripts",
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "ios")
))]
pub mod script;
#[cfg(test)]
mod tests;

pub use ca::Authority;
pub use policy::PolicyBuilder;

use anyhow::{ensure, Context, Result};
use boring::ssl::NameType;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, Version};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use meow_common::conn::{ClientStream, HttpsHandler, HttpsPolicy, ProxyConn};
use meow_transport::tls::{ConnectTypedError, TlsConfig, TlsLayer};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Semaphore};

#[cfg(any(feature = "scripts", feature = "http-capture"))]
type HttpBody = http_body_util::combinators::UnsyncBoxBody<hyper::body::Bytes, hyper::Error>;
#[cfg(not(any(feature = "scripts", feature = "http-capture")))]
type HttpBody = Incoming;

fn forward_body(body: Incoming) -> HttpBody {
    #[cfg(any(feature = "scripts", feature = "http-capture"))]
    {
        http_body_util::BodyExt::boxed_unsync(body)
    }
    #[cfg(not(any(feature = "scripts", feature = "http-capture")))]
    {
        body
    }
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BUFFER: usize = 64 * 1024;

fn dns_name(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

fn same_https_authority(candidate: &str, routed: &str) -> bool {
    // Only DNS names reach this handler. Compare the entire port suffix so
    // malformed ports and userinfo cannot disappear during normalization.
    let (host, port) = candidate.split_once(':').unwrap_or((candidate, "443"));
    let (expected, expected_port) = routed.split_once(':').unwrap_or((routed, "443"));
    port == expected_port && dns_name(host).eq_ignore_ascii_case(dns_name(expected))
}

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

    fn recent_events(&self) -> Vec<serde_json::Value> {
        self.policy.history.recent()
    }

    #[cfg(all(
        feature = "scripts",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    fn script_list(&self) -> Vec<serde_json::Value> {
        self.policy.scripts.list()
    }

    async fn serve(
        &self,
        host: &str,
        port: u16,
        client: &mut dyn ClientStream,
        remote: Box<dyn ProxyConn>,
    ) -> io::Result<()> {
        let mut event = self.policy.history.event(host, "tls");
        let _slot = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.slots.acquire())
            .await
            .inspect_err(|_| event.result = "session-limit")
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MITM connection limit"))?
            .map_err(io::Error::other)?;
        self.process(host, port, client, remote, &mut event)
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
        event: &mut diagnostics::Event<'_>,
    ) -> Result<()> {
        if self.policy.selected(host, port) != Some(true) {
            event.result = "outside-policy";
            anyhow::bail!("host outside MITM policy");
        }
        let host = dns_name(host);
        let (client, upstream) = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let acceptor = self
                .authority
                .acceptor(host)
                .await
                .inspect_err(|_| event.result = "leaf-failed")?;
            let client = tokio_boring::accept(&acceptor, client)
                .await
                .inspect_err(|_| event.result = "client-tls-failed")
                .map_err(|_| anyhow::anyhow!("MITM client TLS handshake failed"))?;
            if client
                .ssl()
                .servername(NameType::HOST_NAME)
                .is_some_and(|sni| !dns_name(sni).eq_ignore_ascii_case(host))
            {
                event.result = "sni-mismatch";
                anyhow::bail!("MITM SNI mismatch");
            }
            let mut tls = TlsConfig::new(host);
            tls.alpn.push("http/1.1".to_owned());
            tls.additional_roots
                .clone_from(&self.authority.upstream_roots);
            let upstream = TlsLayer::new(&tls)
                .inspect_err(|_| event.result = "upstream-tls-failed")?
                .connect_typed(remote)
                .await
                .inspect_err(|_| event.result = "upstream-tls-failed")
                .map_err(ConnectTypedError::into_transport)
                .context("MITM upstream TLS handshake failed")?;
            Ok::<_, anyhow::Error>((client, upstream))
        })
        .await
        .inspect_err(|_| event.result = "handshake-timeout")
        .context("MITM handshake timeout")??;
        event.result = "established";
        event.finish();

        let (sender, upstream) = http1::Builder::new()
            .max_buf_size(MAX_BUFFER)
            .handshake(TokioIo::new(upstream))
            .await?;
        let origin = Origin {
            #[cfg(feature = "http-capture")]
            host,
            authority: if port == 443 {
                host.to_owned()
            } else {
                format!("{host}:{port}")
            },
            policy: &self.policy,
            sender: Mutex::new(sender),
        };
        let service = service_fn(|req| origin.forward(req));
        let server = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .max_buf_size(MAX_BUFFER)
            .serve_connection(TokioIo::new(client), service);
        tokio::pin!(server);
        // Both drivers live inside the tunnel's connection guard. An upstream
        // close still has to drain any response queued for the downstream.
        tokio::select! {
            result = &mut server => result?,
            result = upstream => {
                // Even a failed idle upstream can coincide with a local
                // script response that is still being written.
                server.as_mut().graceful_shutdown();
                let drained = server.await;
                result?;
                drained?;
            }
        }
        Ok(())
    }
}

struct Origin<'a> {
    #[cfg(feature = "http-capture")]
    host: &'a str,
    authority: String,
    policy: &'a policy::Policy,
    sender: Mutex<SendRequest<HttpBody>>,
}

impl Origin<'_> {
    async fn forward(&self, request: Request<Incoming>) -> Result<Response<HttpBody>> {
        ensure!(
            request.method() != Method::CONNECT
                && request.uri().authority().is_none()
                && request.uri().scheme().is_none()
                && request.uri().path().starts_with('/'),
            "expected origin-form HTTPS request"
        );
        let mut hosts = request.headers().get_all(header::HOST).iter();
        let host = hosts.next().context("missing Host")?.to_str()?;
        ensure!(
            hosts.next().is_none() && same_https_authority(host, &self.authority),
            "MITM Host mismatch"
        );
        let url = format!("https://{}{}", self.authority, request.uri());
        let mut request = request.map(forward_body);
        #[cfg(feature = "http-capture")]
        let exchange = capture::begin(self.host, &url, &mut request);
        strip_hop_headers(request.version(), request.headers_mut())?;
        self.policy.rewrite(&url, false, request.headers_mut())?;
        #[cfg(all(
            feature = "scripts",
            not(target_env = "ohos"),
            any(target_os = "linux", target_os = "macos", target_os = "ios")
        ))]
        let (request, url, reply) = {
            let mut url = url;
            let scripts = &self.policy.scripts;
            let id = scripts.request_id();
            #[cfg(feature = "http-capture")]
            if let Some(exchange) = &exchange {
                exchange.request_id(&id);
            }
            if let Some(local) = scripts.request(&mut request, &mut url, &id).await? {
                #[cfg(feature = "http-capture")]
                let local = {
                    let mut local = local;
                    if let Some(exchange) = &exchange {
                        capture::observe_response(exchange, Stage::Response, &mut local);
                    }
                    local
                };
                return Ok(local);
            }
            let reply = scripts.response_hook(&url, &id, &mut request);
            (request, url, reply)
        };
        #[cfg(feature = "http-capture")]
        let request = {
            let mut request = request;
            if let Some(exchange) = &exchange {
                capture::observe_request(exchange, Stage::UpstreamRequest, &url, &mut request);
            }
            request
        };
        let mut sender = self.sender.lock().await;
        sender.ready().await?;
        let mut response = sender.send_request(request).await?.map(forward_body);
        #[cfg(feature = "http-capture")]
        if let Some(exchange) = &exchange {
            capture::observe_response(exchange, Stage::OriginResponse, &mut response);
        }
        // One upstream socket backs the entire session. Signal its last
        // response before the downstream can reuse the connection.
        let close_delimited = !response.body().is_end_stream()
            && !response.headers().contains_key(header::CONTENT_LENGTH)
            && !response.headers().contains_key(header::TRANSFER_ENCODING);
        let close = strip_hop_headers(response.version(), response.headers_mut())?;
        self.policy.rewrite(&url, true, response.headers_mut())?;
        #[cfg(all(
            feature = "scripts",
            not(target_env = "ohos"),
            any(target_os = "linux", target_os = "macos", target_os = "ios")
        ))]
        if let Some(hook) = reply {
            hook.apply(&mut response).await?;
        }
        if close || close_delimited {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        #[cfg(feature = "http-capture")]
        if let Some(exchange) = &exchange {
            capture::observe_response(exchange, Stage::Response, &mut response);
        }
        Ok(response)
    }
}

/// Returns whether this hop requires the connection to close.
fn strip_hop_headers(version: Version, headers: &mut HeaderMap) -> Result<bool> {
    ensure!(
        !headers.contains_key(header::UPGRADE),
        "HTTP upgrade unsupported"
    );
    let mut nominated = Vec::new();
    let mut keep_alive = version == Version::HTTP_11;
    let mut close = false;
    for connection in headers.get_all(header::CONNECTION) {
        for item in connection
            .to_str()?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let name: HeaderName = item.parse()?;
            close |= name == "close";
            keep_alive |= name == "keep-alive";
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
    Ok(close || !keep_alive)
}
