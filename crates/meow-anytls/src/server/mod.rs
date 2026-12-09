//! Server implementation for AnyTLS protocol

pub mod handler;
#[allow(
    clippy::module_inception,
    reason = "upstream vendored module layout (anytls-rs::server::server)"
)]
pub mod server;
pub mod udp_proxy;

pub use handler::*;
pub use server::*;
pub use udp_proxy::*;
