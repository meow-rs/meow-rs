//! Shared loopback AnyTLS server and `rustls` certificate fixtures for `meow-rs` integration suites.

pub mod anytls;
pub mod tls;

pub use anytls::LoopbackAnytlsServer;
