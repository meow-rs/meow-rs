//! Cloudflare WARP MASQUE (`cf-connect-ip`) outbound wire support.
#![allow(
    dead_code,
    reason = "phase-1 wire spike scaffolding; the phase-2 driver consumes these items"
)]

mod keys;
#[cfg(test)]
mod mock;
mod spike;
mod tls;
mod wire;

pub(crate) use keys::{ClientIdentity, ServerPin};
