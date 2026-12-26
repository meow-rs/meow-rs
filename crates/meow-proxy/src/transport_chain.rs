//! Transport-layer chain builder for proxy adapters.
//!
//! `TransportChain` applies a sequence of [`meow_transport::Transport`] layers
//! to a raw TCP stream. Layers are applied left-to-right (TLS wraps TCP first;
//! WS wraps TLS+TCP second).
//!
//! # Example
//!
//! ```text
//! // VLESS over WS over TLS:
//! let mut chain = TransportChain::empty();
//! chain.push(Box::new(TlsLayer::new(&tls_cfg)?));
//! chain.push(Box::new(WsLayer::new(ws_cfg)));
//! let stream = chain.connect(Box::new(tcp)).await?;
//! ```

use meow_common::Result;
use meow_transport::{Stream, Transport};

/// An ordered sequence of transport layers applied to a TCP stream.
///
/// `len()` is the number of layers; 0 means plain TCP (no wrapping).
pub struct TransportChain {
    layers: Vec<Box<dyn Transport>>,
}

impl TransportChain {
    pub fn empty() -> Self {
        Self { layers: Vec::new() }
    }

    /// Number of layers in the chain (0 = plain TCP).
    pub fn len(&self) -> usize {
        self.layers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Append a layer to the end of the chain (applied last).
    pub fn push(&mut self, layer: Box<dyn Transport>) {
        self.layers.push(layer);
    }

    /// Apply all layers in order to `raw`, returning the fully-wrapped stream.
    pub async fn connect(&self, raw: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        let mut stream = raw;
        for layer in &self.layers {
            stream = layer
                .connect(stream)
                .await
                .map_err(crate::transport_to_proxy_err)?;
        }
        Ok(stream)
    }

    /// [`Self::connect`], offering the multiplexed connection the outermost
    /// layer opens (gRPC, xhttp) to later [`Self::reuse`] calls. Only for a
    /// user dial straight to the server: a stream over a relay chain or a
    /// `dialer-proxy`, or a probe, must not be shared.
    pub async fn connect_shared(&self, raw: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        let Some((last, inner)) = self.layers.split_last() else {
            return Ok(raw);
        };
        let mut stream = raw;
        for layer in inner {
            stream = layer
                .connect(stream)
                .await
                .map_err(crate::transport_to_proxy_err)?;
        }
        last.connect_shared(stream)
            .await
            .map_err(crate::transport_to_proxy_err)
    }

    /// [`Self::connect`] carrying the caller's `internal` flag to the
    /// outermost layer (self-dialing transports use it for extra connections
    /// and UDP associations).
    pub async fn connect_with_internal(
        &self,
        raw: Box<dyn Stream>,
        internal: bool,
    ) -> Result<Box<dyn Stream>> {
        let mut stream = raw;
        for layer in &self.layers {
            stream = layer
                .connect_with_internal(stream, internal)
                .await
                .map_err(crate::transport_to_proxy_err)?;
        }
        Ok(stream)
    }

    /// [`Self::connect_shared`] carrying the caller's `internal` flag.
    pub async fn connect_shared_with_internal(
        &self,
        raw: Box<dyn Stream>,
        internal: bool,
    ) -> Result<Box<dyn Stream>> {
        let Some((last, inner)) = self.layers.split_last() else {
            return Ok(raw);
        };
        let mut stream = raw;
        for layer in inner {
            stream = layer
                .connect(stream)
                .await
                .map_err(crate::transport_to_proxy_err)?;
        }
        last.connect_shared_with_internal(stream, internal)
            .await
            .map_err(crate::transport_to_proxy_err)
    }

    /// [`Self::reuse`] carrying the caller's `internal` flag.
    pub async fn reuse_with_internal(&self, internal: bool) -> Option<Box<dyn Stream>> {
        self.layers.last()?.reuse_with_internal(internal).await
    }

    /// Forget the shared multiplexed connection, if any (`reset_sessions`).
    pub fn reset(&self) {
        if let Some(last) = self.layers.last() {
            last.reset();
        }
    }

    /// A new stream on a connection the outermost layer multiplexes (gRPC),
    /// with no dial; `None` when there is nothing to reuse.
    pub async fn reuse(&self) -> Option<Box<dyn Stream>> {
        self.layers.last()?.reuse().await
    }

    /// True when the outermost layer dials its own endpoint (QUIC for XHTTP
    /// over HTTP/3) rather than consuming the adapter's TCP stream.
    pub fn self_dialing(&self) -> bool {
        self.layers.last().is_some_and(|layer| layer.self_dialing())
    }

    /// Whether a relay-supplied stream can carry the full tunnel through the
    /// outermost layer (no out-of-band upload connection).
    pub fn relay_stream_compatible(&self) -> bool {
        self.layers
            .last()
            .is_none_or(|layer| layer.relay_stream_compatible())
    }

    /// The uTLS `client-fingerprint` profile the chain's TLS layer baked
    /// at construction (issue #974); `None` on a chain without TLS (or one
    /// whose TLS runs unshaped).
    #[doc(hidden)]
    pub fn tls_fingerprint(&self) -> Option<&str> {
        self.layers.iter().find_map(|layer| {
            layer
                .as_any()?
                .downcast_ref::<meow_transport::tls::TlsLayer>()?
                .fingerprint()
        })
    }
}
