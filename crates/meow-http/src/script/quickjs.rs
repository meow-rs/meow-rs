//! One QuickJS-NG runtime per hook, owned by the blocking worker.
use super::{host::Session, MAX_MESSAGE};
use anyhow::Result;
use meow_quickjs::Limits;
use std::time::{Duration, Instant};

fn limits(deadline: Instant) -> Limits {
    Limits {
        deadline,
        // Allow a full binary body, Base64 messages and HTTP callback data
        // to coexist, while bounding allocations made by guest code.
        memory_bytes: 128 * 1024 * 1024,
        max_string_units: MAX_MESSAGE,
    }
}

pub(super) fn validate(source: &str) -> Result<()> {
    limits(Instant::now() + Duration::from_secs(1)).validate(source)?;
    Ok(())
}

pub(super) fn run(source: &str, input: &str, mut session: Session) -> Result<String> {
    let output = limits(session.deadline).run(
        input,
        include_str!("globals.js"),
        source,
        "__meowResult()",
        |message| session.call(message).ok(),
    )?;
    Ok(output)
}
