//! Cloudflare WARP MASQUE (`cf-connect-ip`) outbound wire support.
// The driver is fully wired internally and loopback-tested; its public
// surface gains a non-test consumer with the adapter facade in the next
// phase-2 commit, which drops this allowance.
#![allow(dead_code, reason = "adapter facade lands in the next phase-2 commit")]
mod adapter;
mod config;
mod driver;
mod keys;
mod loopback_test;
#[cfg(test)]
mod mock;
mod spike;
mod tls;
mod wire;

pub(crate) use keys::{ClientIdentity, ServerPin};
