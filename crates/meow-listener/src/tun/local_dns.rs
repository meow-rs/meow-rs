//! Local DNS server for TUN mode (seeker-style).
//!
//! Binds UDP sockets to `127.0.0.1:53` and `[::1]:53`, answering DNS
//! queries via `BoundDnsServer::run` — the same hardened serve loop
//! (inline local answers, semaphore-bounded upstream tasks) and
//! `handle_query` pipeline used by the main DNS server and the TUN
//! dns-hijack path.  System DNS is set to
//! `127.0.0.1` / `::1` by `DnsGuard`, so all DNS queries from the OS DNS
//! Client arrive at these sockets directly — no TUN netstack traversal
//! needed.
//!
//! This is the seeker approach: instead of relying on DNS queries
//! traversing the TUN userspace IP stack (which only handles IPv4 and
//! requires complex routing), we run a real UDP socket that the OS can
//! reach via loopback.  Both IPv4 and IPv6 queries are handled, returning
//! fake IPs that route through the TUN device.
//!
//! Binding is split from serving: `bind()` must be called (and must
//! succeed) *before* `DnsGuard` repoints the OS resolver at loopback.
//! If port 53 is already taken (ICS, Docker, another resolver), startup
//! fails loudly instead of leaving the whole machine with its DNS aimed
//! at an address nothing listens on.

use std::io;
use std::sync::Arc;

use meow_dns::server::{BoundDnsServer, ResolverSlot};
use tokio::net::UdpSocket;
use tracing::info;

/// The pre-bound loopback DNS servers. Produced by [`bind`], consumed by
/// [`run`]. Each server already owns its registered socket: there is no
/// intermediate state in which a bound port and its startup-permit reference
/// are separate locals whose destruction order can reopen the successor gate
/// before the port closes.
pub struct Servers {
    v4: BoundDnsServer,
    v6: BoundDnsServer,
}

/// Bind the loopback DNS sockets on `127.0.0.1:53` and `[::1]:53`.
///
/// Errors if either bind fails — the caller must treat that as a fatal
/// startup error and must NOT repoint the system DNS at loopback.
///
/// `startup_permit` is the DNS-guard startup gate won before these ports
/// are bound. One reference moves inside each socket registration at the
/// same construction point that wraps the freshly bound socket: cancellation
/// while the second bind is in flight, an IPv6 bind failure, or abandonment
/// before the service task is spawned therefore all reuse the registered
/// socket's single drop order — close the port first, release the permit
/// reference only with the socket's last strong reference.
#[cfg_attr(
    not(target_os = "windows"),
    allow(
        dead_code,
        reason = "non-Windows builds compile this module only for its tests"
    )
)]
pub async fn bind(
    resolver: ResolverSlot,
    startup_permit: Arc<tokio::sync::SemaphorePermit<'static>>,
) -> io::Result<Servers> {
    bind_endpoints("127.0.0.1:53", "[::1]:53", resolver, startup_permit).await
}

async fn bind_endpoints(
    v4_addr: &str,
    v6_addr: &str,
    resolver: ResolverSlot,
    startup_permit: Arc<tokio::sync::SemaphorePermit<'static>>,
) -> io::Result<Servers> {
    let v4_socket = UdpSocket::bind(v4_addr)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("bind {v4_addr}: {e}")))?;
    // Coerce once at the binding: `Arc::clone` is generic over the exact
    // pointee type, so cloning first would never apply the unsized coercion
    // to the trait object. There is no await between either socket bind and
    // its registration below, so cancellation cannot observe a bare socket
    // beside a separately owned permit reference.
    let hold: Arc<dyn std::any::Any + Send + Sync> = startup_permit;
    let v4 = BoundDnsServer::from_slot(v4_socket, Arc::clone(&resolver), Some(Arc::clone(&hold)));
    let v6_socket = UdpSocket::bind(v6_addr)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("bind {v6_addr}: {e}")))?;
    let v6 = BoundDnsServer::from_slot(v6_socket, resolver, Some(hold));
    Ok(Servers { v4, v6 })
}

/// Serve DNS on the pre-bound servers until both serve loops end.
///
/// The resolver slot is already inside each server, so `PUT /configs`
/// resolver swaps reach these servers without restarting the TUN listener —
/// the OS resolver is pointed at these sockets on Windows, so a stale
/// generation here would strand system DNS (issue #514). This task receives
/// no startup-permit reference of its own: aborting it cannot release the
/// gate while an in-flight reply still holds an upgraded socket reference
/// across its `send_to`.
pub async fn run(servers: Servers) {
    let Servers { v4, v6 } = servers;
    info!("tun local-dns: serving on 127.0.0.1:53 and [::1]:53");
    let _ = tokio::join!(v4.run(), v6.run());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_resolver_slot() -> ResolverSlot {
        meow_dns::new_resolver_slot(Arc::new(meow_dns::Resolver::new(
            Vec::new(),
            Vec::new(),
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        )))
    }

    async fn test_permit() -> Arc<tokio::sync::SemaphorePermit<'static>> {
        static SEMAPHORE: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
        let semaphore = SEMAPHORE.get_or_init(|| tokio::sync::Semaphore::new(1));
        Arc::new(
            semaphore
                .acquire()
                .await
                .expect("test semaphore is never closed"),
        )
    }

    /// r35 red/green: the permit must already live inside the registered
    /// sockets when bind returns — before any service task exists. A startup
    /// cancelled in that window must therefore reuse the socket registration's
    /// drop order rather than destroying a separate permit local first.
    #[tokio::test]
    async fn startup_permit_enters_each_socket_at_bind_time() {
        let permit = test_permit().await;
        assert_eq!(Arc::strong_count(&permit), 1);
        let servers = bind_endpoints(
            "127.0.0.1:0",
            "[::1]:0",
            empty_resolver_slot(),
            Arc::clone(&permit),
        )
        .await
        .unwrap();
        assert_eq!(
            Arc::strong_count(&permit),
            3,
            "both registered sockets must hold the permit before the service starts"
        );
        let v4_addr = servers.v4.local_addr().unwrap();
        let v6_addr = servers.v6.local_addr().unwrap();
        drop(servers);
        tokio::task::yield_now().await;
        assert_eq!(
            Arc::strong_count(&permit),
            1,
            "dropping the unserved registrations retires their two permit references"
        );
        assert!(
            UdpSocket::bind(v4_addr).await.is_ok(),
            "the IPv4 port must close with its registration"
        );
        assert!(
            UdpSocket::bind(v6_addr).await.is_ok(),
            "the IPv6 port must close with its registration"
        );
    }

    /// The service frame itself must add no permit reference: the only two
    /// non-caller references are the ones inside the registered sockets, so
    /// aborting the frame cannot open the successor gate early.
    #[tokio::test]
    async fn run_frame_holds_no_startup_permit_reference() {
        let permit = test_permit().await;
        let servers = bind_endpoints(
            "127.0.0.1:0",
            "[::1]:0",
            empty_resolver_slot(),
            Arc::clone(&permit),
        )
        .await
        .unwrap();
        assert_eq!(Arc::strong_count(&permit), 3);

        let service = tokio::spawn(run(servers));
        tokio::task::yield_now().await;
        assert_eq!(
            Arc::strong_count(&permit),
            3,
            "the running service frame must not add a permit reference"
        );
        service.abort();
        let _ = service.await;
        tokio::task::yield_now().await;
        assert_eq!(
            Arc::strong_count(&permit),
            1,
            "aborting the service drops the registered sockets and their two references"
        );
    }

    /// The IPv6 failure branch is the same lifetime edge: the already bound
    /// IPv4 socket has its permit reference inside its registration, so error
    /// unwinding cannot leave a leaked reference nor expose a bare socket.
    #[tokio::test]
    async fn ipv6_bind_failure_unwinds_the_registered_ipv4_server() {
        let occupant = UdpSocket::bind("[::1]:0").await.unwrap();
        let occupied = occupant.local_addr().unwrap().to_string();
        let permit = test_permit().await;
        let before = Arc::strong_count(&permit);

        let result = bind_endpoints(
            "127.0.0.1:0",
            &occupied,
            empty_resolver_slot(),
            Arc::clone(&permit),
        )
        .await;
        assert!(
            result.is_err(),
            "the occupied IPv6 endpoint must fail the bind"
        );
        assert_eq!(
            Arc::strong_count(&permit),
            before,
            "the failed bind must unwind both socket-held permit references"
        );
        drop(occupant);
    }
}
