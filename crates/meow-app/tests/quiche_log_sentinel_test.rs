//! Zero-credential logging (spec §8): quiche's TRACE formatter prints Retry
//! tokens, stateless-reset tokens and peer close reasons byte-wise. Those
//! records must never reach either log distribution path — console output or
//! the `GET /logs` broadcast. The drop happens at the `log` → tracing bridge
//! ahead of all fan-out; this sentinel drives synthetic look-alike records
//! through the exact production stack (sanitizing bridge + fmt layer +
//! broadcast layer) and scans both exits.
//!
//! Global logger/subscriber state is once-per-process, which is exactly why
//! these assertions live in their own integration binary.

use std::sync::{Arc, Mutex};

use meow_api::log_stream::LogBroadcastLayer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::prelude::*;

const QUICHE_SENTINEL: &str = "SENTINEL-quiche-retry-token-4f8a2c";
const WS_SENTINEL: &str = "SENTINEL-ws-frame-payload-91be07";
const CONTROL: &str = "CONTROL-quiche-debug-lifecycle-33d1";

#[derive(Clone, Default)]
struct BufferWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufferWriter {
    type Writer = BufferWriter;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn dependency_trace_sentinels_reach_neither_log_exit() {
    // The production two-exit stack: console fmt layer and the /logs
    // broadcast, both at TRACE so nothing is filtered downstream — every
    // record the bridge lets through would land in both.
    let console = BufferWriter::default();
    let console_sink = console.clone();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let mut ws_rx = tx.subscribe();
    let broadcast = LogBroadcastLayer { tx }.with_filter(LevelFilter::TRACE);
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(console_sink)
                .with_ansi(false)
                .with_filter(LevelFilter::TRACE),
        )
        .with(broadcast);
    log::set_boxed_logger(Box::new(
        meow_app::log_sanitizer::SanitizingLogTracer::new(),
    ))
    .expect("install sanitizing bridge");
    tracing::subscriber::set_global_default(subscriber).expect("install subscriber");
    log::set_max_level(log::LevelFilter::Trace);

    // The sentinels: exact shapes quiche and tungstenite emit at TRACE.
    log::trace!(target: "quiche", "rx pkt Retry token={QUICHE_SENTINEL}");
    log::trace!(target: "quiche::frame", "reset token={QUICHE_SENTINEL}");
    log::trace!(target: "tungstenite::protocol", "Sending frame: {WS_SENTINEL}");
    // The control: lifecycle diagnostics at DEBUG must survive everywhere.
    log::debug!(target: "quiche", "{CONTROL}");

    // Both exits are synchronous layers — emission already fanned out.
    let console_text = String::from_utf8_lossy(&console.0.lock().unwrap()).into_owned();
    let mut broadcast_text = String::new();
    while let Ok(msg) = ws_rx.try_recv() {
        broadcast_text.push_str(&msg.payload);
        broadcast_text.push('\n');
    }

    for (exit, text) in [("console", &console_text), ("/logs", &broadcast_text)] {
        assert!(
            !text.contains(QUICHE_SENTINEL),
            "quiche TRACE sentinel leaked into the {exit} exit: {text}"
        );
        assert!(
            !text.contains(WS_SENTINEL),
            "tungstenite TRACE sentinel leaked into the {exit} exit: {text}"
        );
        assert!(
            text.contains(CONTROL),
            "quiche DEBUG lifecycle control must survive in the {exit} exit"
        );
    }
}
