//! TUIC v5 outbound client (QUIC + TLS 1.3 over quiche/BoringSSL).
//!
//! Implemented in-tree as a minimal MIT-licensed client. Protocol layout was
//! cross-checked against the public TUIC v5 specification and the MIT
//! iway/shoes Rust implementations.

mod client;
mod config;
mod driver;
mod error;
pub(crate) mod proto;
mod tcp;
mod tls;

pub use client::{TuicClient, UdpSession, DEFAULT_QUIC_CONNECTIONS, MAX_QUIC_CONNECTIONS};
pub use config::{Config, UdpRelayMode};
#[cfg(test)]
pub(crate) use driver::Cmd;
pub use error::{Error, Result};
pub use proto::Target;
pub(crate) use tcp::DuplexFin;
pub use tcp::{DuplexReadHalf, DuplexStream, DuplexWriteHalf};
