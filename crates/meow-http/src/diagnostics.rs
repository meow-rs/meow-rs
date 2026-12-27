//! Bounded to one admitted HTTPS policy. Never record URLs, headers, bodies,
//! script paths, guest strings or transport errors.
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime};

const CAPACITY: usize = 256;
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Default, Clone)]
pub(crate) struct History(Arc<Mutex<VecDeque<Arc<Value>>>>);

impl History {
    pub fn recent(&self) -> Vec<Value> {
        let snapshot = self.0.lock().clone();
        snapshot.into_iter().map(|item| (*item).clone()).collect()
    }

    pub fn event(&self, host: &str, phase: &'static str) -> Event<'_> {
        Event {
            history: self,
            start: Instant::now(),
            fields: Some(json!({"host": label(host), "phase": phase})),
            result: "cancelled",
        }
    }
}

pub(crate) fn label(name: &str) -> String {
    if name.contains("://") || name.contains(['?', '#', '@']) {
        return "[redacted]".into();
    }
    name.chars().filter(|c| !c.is_control()).take(253).collect()
}

pub(crate) struct Event<'a> {
    history: &'a History,
    start: Instant,
    fields: Option<Value>,
    pub result: &'static str,
}

impl Event<'_> {
    #[cfg(all(
        feature = "scripts",
        not(target_env = "ohos"),
        any(target_os = "linux", target_os = "macos", target_os = "ios")
    ))]
    pub fn fields(&mut self) -> &mut Value {
        self.fields.as_mut().expect("event still open")
    }

    pub fn finish(&mut self) {
        let Some(mut fields) = self.fields.take() else {
            return;
        };
        fields["result"] = self.result.into();
        fields["duration_us"] = (self.start.elapsed().as_micros() as u64).into();
        fields["time_ms"] = (SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64)
            .into();
        let mut items = self.history.0.lock();
        if items.len() == CAPACITY {
            items.pop_front();
        }
        fields["id"] = SEQUENCE.fetch_add(1, Ordering::Relaxed).into();
        items.push_back(Arc::new(fields));
    }
}

impl Drop for Event<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

#[test]
fn history_is_bounded_and_policy_local() {
    let history = History::default();
    for _ in 0..300 {
        history.event("unit.test", "tls").result = "client-tls-failed";
    }
    let events = history.recent();
    assert_eq!(events.len(), CAPACITY);
    assert_eq!(events[0]["result"], "client-tls-failed");
    assert!(events
        .windows(2)
        .all(|pair| pair[0]["id"].as_u64() < pair[1]["id"].as_u64()));
    assert!(History::default().recent().is_empty());
}
