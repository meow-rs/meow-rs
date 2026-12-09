//! Network-related utilities (TCP tuning)

use std::time::Duration;
use tokio::net::TcpStream;
use tracing::debug;

/// Enable `TCP_NODELAY` on a TCP stream (best-effort).
pub fn set_nodelay(stream: &TcpStream, context: &str) {
    if let Err(err) = stream.set_nodelay(true) {
        debug!(
            "[Net] Failed to enable TCP_NODELAY for {}: {}",
            context, err
        );
    }
}

/// Enable low-latency options on a TCP stream (best-effort).
///
/// Only for streams this crate dialed itself: a host-installed
/// `TcpDialer` already applied the host app's outbound keepalive policy,
/// and overwriting it here would silently fight that posture — callers
/// use [`set_nodelay`] alone on bridge-owned streams.
pub fn configure_tcp_stream(stream: &TcpStream, context: &str) {
    set_nodelay(stream, context);

    #[cfg(any(unix, windows))]
    {
        use socket2::{SockRef, TcpKeepalive};

        let keepalive = TcpKeepalive::new()
            .with_time(Duration::from_secs(120))
            .with_interval(Duration::from_secs(30));

        if let Err(err) = SockRef::from(stream).set_tcp_keepalive(&keepalive) {
            debug!(
                "[Net] Failed to configure TCP keepalive for {}: {}",
                context, err
            );
        }
    }
}

/// Whether `err` is the peer ending the connection (EOF, TLS without
/// `close_notify`, RST, or a broken pipe). Servers drop idle pooled
/// sessions this way routinely, so it is logged at debug, as upstream
/// (sing-anytls) does not log it at all; the error still propagates.
pub fn is_peer_disconnect(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
    ) || {
        let msg = err.to_string();
        msg.contains("close_notify") || msg.contains("unexpected EOF")
    }
}

#[cfg(test)]
mod tests {
    use super::is_peer_disconnect;
    use std::io::{Error, ErrorKind};

    #[test]
    fn peer_disconnects_are_recognised_and_real_errors_are_not() {
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            assert!(is_peer_disconnect(&Error::from(kind)), "{kind:?}");
        }
        assert!(is_peer_disconnect(&Error::other(
            "peer closed connection without sending TLS close_notify"
        )));
        assert!(!is_peer_disconnect(&Error::from(ErrorKind::TimedOut)));
        assert!(!is_peer_disconnect(&Error::from(ErrorKind::InvalidData)));
    }
}
