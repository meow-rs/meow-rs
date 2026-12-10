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

/// Whether `err` is an abrupt EOF or a TLS close without `close_notify`
/// (rustls reports `close_notify`; BoringSSL reports lowercase
/// `unexpected eof while reading`).
pub(crate) fn is_tls_eof(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::UnexpectedEof || {
        let msg = err.to_string();
        msg.contains("close_notify") || contains_ascii_ignore_case(&msg, "unexpected eof")
    }
}

/// Whether `err` is the peer ending the connection (EOF, TLS without
/// `close_notify`, RST, or a broken pipe). Servers drop idle pooled
/// sessions this way routinely, so it is logged at debug, as upstream
/// (sing-anytls) does not log it at all; the error still propagates.
pub(crate) fn is_peer_disconnect(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
    ) || is_tls_eof(err)
}

/// Whether `err` represents normal session teardown or a peer disconnect
/// (already closed, EOF / missing `close_notify`, RST, or broken pipe).
pub(crate) fn is_expected_session_close(err: &crate::util::AnyTlsError) -> bool {
    match err {
        crate::util::AnyTlsError::SessionClosed => true,
        crate::util::AnyTlsError::Io(e) => is_peer_disconnect(e),
        _ => false,
    }
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    debug_assert!(!needle.is_empty());
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::{is_expected_session_close, is_peer_disconnect, is_tls_eof};
    use crate::util::AnyTlsError;
    use std::io::{Error, ErrorKind};

    #[test]
    fn peer_disconnects_are_recognised_and_real_errors_are_not() {
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
        ] {
            let err = Error::from(kind);
            assert!(is_peer_disconnect(&err), "{kind:?}");
            assert!(is_expected_session_close(&AnyTlsError::Io(err)), "{kind:?}");
        }
        assert!(is_tls_eof(&Error::from(ErrorKind::UnexpectedEof)));
        assert!(!is_tls_eof(&Error::from(ErrorKind::ConnectionReset)));

        // Rustls close_notify and both uppercase/lowercase (BoringSSL) unexpected EOF.
        for msg in [
            "peer closed connection without sending TLS close_notify",
            "unexpected EOF",
            "unexpected eof while reading",
        ] {
            let err = Error::other(msg);
            assert!(is_tls_eof(&err), "{msg}");
            assert!(is_peer_disconnect(&err), "{msg}");
            assert!(is_expected_session_close(&AnyTlsError::Io(err)), "{msg}");
        }

        assert!(is_expected_session_close(&AnyTlsError::SessionClosed));
        assert!(!is_expected_session_close(&AnyTlsError::Protocol(
            "bad frame".into()
        )));
        assert!(!is_peer_disconnect(&Error::from(ErrorKind::TimedOut)));
        assert!(!is_peer_disconnect(&Error::from(ErrorKind::InvalidData)));
        assert!(!is_expected_session_close(&AnyTlsError::Io(Error::from(
            ErrorKind::TimedOut
        ))));
    }
}
