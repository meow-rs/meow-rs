//! Shared quiche HTTP/3 client driver used by TrustTunnel's H3 transport and
//! the XHTTP HTTP/3 layer (`xhttp-h3`).

pub(crate) mod driver;
pub(crate) mod stream;
pub(crate) mod tls;

/// Spawn a task carrying the caller's tracing subscriber (tests rely on the
/// captured log subscriber crossing task boundaries).
pub(crate) fn spawn_scoped<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    use tracing::instrument::WithSubscriber;
    tokio::spawn(future.with_current_subscriber())
}
