//! Native pure-Rust Tailscale & Headscale mesh integration (`type: tailscale`).

pub mod adapter;
pub mod control;
pub mod crypto;
pub mod derp;
pub mod magicsock;
pub mod node;
pub mod router;
pub mod state;
pub mod types;

pub use adapter::TailscaleAdapter;
pub use node::{TailscaleConfig, TailscaleDialers, TailscaleMutablePrefs, TailscaleNode};
