//! One QuickJS-NG runtime per hook, owned by the blocking worker.
use super::{
    host::{Reply, Session},
    MAX_BODY, MAX_MESSAGE,
};
use anyhow::Result;
use meow_quickjs::Limits;
use std::time::{Duration, Instant};

fn limits(deadline: Instant) -> Limits {
    Limits {
        deadline,
        // Bound guest allocations including native strings and typed arrays.
        memory_bytes: 128 * 1024 * 1024,
        max_string_units: MAX_MESSAGE,
    }
}

pub(super) fn validate(source: &str) -> Result<()> {
    limits(Instant::now() + Duration::from_secs(1)).validate(source)?;
    Ok(())
}

struct Events<'a>(&'a mut Session);

impl meow_quickjs::EventHandler for Events<'_> {
    type Error = anyhow::Error;
    fn execution_deadline(&self) -> Option<Instant> {
        Some(self.0.execution_deadline)
    }

    fn call(&mut self, message: &str, body: Option<Vec<u8>>) -> Option<meow_quickjs::Reply> {
        Some(match self.0.call(message, body).ok()? {
            Reply::Json(json) => meow_quickjs::Reply::Json(json),
            Reply::Text(text) => meow_quickjs::Reply::Text(text),
            Reply::Binary(bytes) => meow_quickjs::Reply::Binary(bytes),
        })
    }

    fn next_turn(&mut self) -> Result<Option<&'static str>> {
        Ok(self.0.next_turn()?.then_some("__meowDispatch()"))
    }
}

pub(super) fn run(source: &str, input: &str, mut session: Session) -> Result<super::Output> {
    let output = limits(session.deadline).run_with_events(
        input,
        include_str!("globals.js"),
        source,
        "__meowResult()",
        MAX_BODY,
        Events(&mut session),
    );
    session.remaining()?;
    session.finish(&output?)
}
