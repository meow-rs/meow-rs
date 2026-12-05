//! The `log`-facade bridge that keeps dependency frame dumps out of every
//! log distribution path.
//!
//! meow's WebSocket transports run *inside* the TLS session, so the pinned
//! tungstenite sees plaintext that rustls/BoringSSL never would: the first
//! Trojan-over-WS binary frame opens with the reusable 56-byte hex password
//! digest, VLESS frames carry the plaintext UUID, and the client upgrade
//! request itself embeds early data (the same digest, base64url) plus any
//! token-bearing `ws-opts` path. tungstenite 0.29 TRACE-logs all of it —
//! `Sending frame: {frame:?}` before masking, the full `Request: …` head,
//! received frames byte-wise.
//!
//! These events' entire content is the payload: there is no redactable
//! form short of dropping them, and per-sink filtering cannot work because
//! `tracing-log` converts every `log` record with static metadata (target
//! `"log"`) — the real module path exists only as an event field, invisible
//! to `Filter`-level decisions on both the console `EnvFilter` and the
//! `/logs` broadcast layer. The one chokepoint ahead of all fan-out is the
//! `log` → tracing bridge itself, so the drop happens here.

use tracing_log::LogTracer;

/// True for `log` records whose emission would put WebSocket plaintext —
/// traffic bytes and reusable credentials alike — into the log pipeline.
/// Anything below TRACE stays: handshake lifecycle, close frames and error
/// diagnostics carry no payload content.
pub fn is_sensitive_ws_trace(target: &str, level: log::Level) -> bool {
    level == log::Level::Trace
        && (target == "tungstenite"
            || target.starts_with("tungstenite::")
            || target == "tokio_tungstenite"
            || target.starts_with("tokio_tungstenite::"))
}

/// True for quiche TRACE records. quiche's frame and packet formatters print
/// Retry tokens, stateless-reset tokens and peer close reasons byte-wise at
/// this level — reusable credentials and session identifiers the spec's
/// zero-credential clause keeps out of every log path. DEBUG and below
/// stay: lifecycle diagnostics carry none of it.
pub fn is_sensitive_quiche_trace(target: &str, level: log::Level) -> bool {
    level == log::Level::Trace && (target == "quiche" || target.starts_with("quiche::"))
}

/// A `log` logger delegating to [`LogTracer`] after dropping
/// [`is_sensitive_ws_trace`] records. Installed in place of the plain
/// `LogTracer` that `tracing_subscriber`'s `init()` would register — the
/// app therefore installs subscriber and logger manually.
pub struct SanitizingLogTracer {
    inner: LogTracer,
}

impl SanitizingLogTracer {
    pub fn new() -> Self {
        Self {
            inner: LogTracer::new(),
        }
    }
}

impl Default for SanitizingLogTracer {
    fn default() -> Self {
        Self::new()
    }
}

impl log::Log for SanitizingLogTracer {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        !is_sensitive_ws_trace(metadata.target(), metadata.level())
            && !is_sensitive_quiche_trace(metadata.target(), metadata.level())
            && log::Log::enabled(&self.inner, metadata)
    }

    fn log(&self, record: &log::Record<'_>) {
        if is_sensitive_ws_trace(record.target(), record.level())
            || is_sensitive_quiche_trace(record.target(), record.level())
        {
            return;
        }
        log::Log::log(&self.inner, record);
    }

    fn flush(&self) {
        log::Log::flush(&self.inner);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_trace_from_both_ws_crates() {
        for target in [
            "tungstenite",
            "tungstenite::protocol",
            "tungstenite::handshake::client",
            "tokio_tungstenite",
            "tokio_tungstenite::compat",
        ] {
            assert!(
                is_sensitive_ws_trace(target, log::Level::Trace),
                "{target} trace must be dropped"
            );
        }
    }

    #[test]
    fn keeps_non_trace_levels_and_other_crates() {
        for level in [
            log::Level::Debug,
            log::Level::Info,
            log::Level::Warn,
            log::Level::Error,
        ] {
            assert!(
                !is_sensitive_ws_trace("tungstenite::protocol", level),
                "tungstenite {level} diagnostics must survive"
            );
        }
        for target in [
            "meow_transport::ws",
            "rustls",
            "tungstenite_extras",
            "not_tungstenite",
        ] {
            assert!(
                !is_sensitive_ws_trace(target, log::Level::Trace),
                "{target} is out of scope"
            );
        }
    }

    #[test]
    fn drops_quiche_trace_but_keeps_lower_levels() {
        for target in ["quiche", "quiche::frame", "quiche::recovery"] {
            assert!(
                is_sensitive_quiche_trace(target, log::Level::Trace),
                "{target} trace must be dropped"
            );
            for level in [log::Level::Debug, log::Level::Info, log::Level::Warn] {
                assert!(
                    !is_sensitive_quiche_trace(target, level),
                    "{target} {level} lifecycle diagnostics must survive"
                );
            }
        }
        assert!(
            !is_sensitive_quiche_trace("quiche_wrapper", log::Level::Trace),
            "prefix lookalikes stay out of scope"
        );
    }
}
