//! Cloudflare WARP MASQUE (`cf-connect-ip`) outbound wire support.

mod adapter;
mod config;
mod driver;
mod ipproc;
mod keys;
#[cfg(test)]
mod loopback_test;
#[cfg(test)]
mod mock;
#[cfg(test)]
mod spike;
mod tls;
mod wire;

pub use adapter::MasqueAdapter;
pub use config::{MasqueConfig, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MTU, DEFAULT_SNI};
pub use keys::{ClientIdentity, ServerPin};
