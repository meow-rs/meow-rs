//! Client implementation for AnyTLS protocol

#[allow(
    clippy::module_inception,
    reason = "upstream vendored module layout (anytls-rs::client::client)"
)]
pub mod client;
pub mod http_proxy;
mod session_pool;

pub use client::*;
pub use http_proxy::*;
pub use session_pool::SessionPoolConfig;

/// Magic address for sing-box UDP-over-TCP v2 streams.
pub const UDP_OVER_TCP_MAGIC_ADDR: &str = "sp.v2.udp-over-tcp.arpa";
