//! Reusable composable stream-transport layers for meow-rs.
//!
//! Each layer wraps an inner [`Box<dyn Stream>`] and produces a new one.
//! Layers compose by chaining [`Transport::connect`] calls:
//!
//! ```text
//! let tcp:  Box<dyn Stream> = tcp_connect(addr).await?;
//! let s     = tls_layer.connect(tcp).await?;
//! let s     = ws_layer.connect(s).await?;
//! // `s` is handed to the VMess/VLESS protocol codec
//! ```
//!
//! Architecture: [ADR-0001](../../docs/adr/0001-meow-transport-crate.md).
//!
//! # Crate boundary invariants (enforced by CI)
//!
//! * No dependency on any other workspace crate (`meow-common`, `meow-proxy`,
//!   `meow-dns`, `meow-config`). This crate is a protocol-agnostic leaf.
//! * No `anyhow::Error` in any public function signature — only [`TransportError`].
//! * Socket ownership (`bind`/`listen`/`TcpListener`) stays out of `src/`; inbound
//!   stream acceptors are allowed, but only over caller-supplied streams.
//!   Test helpers in `tests/support/` are whitelisted.

use std::any::Any;

use tokio::io::{AsyncRead, AsyncWrite};

pub use error::TransportError;

/// Upper bound on remote-supplied HTTP extra-header lists —
/// `xhttp-opts.headers` and `http-upgrade-opts.headers` alike. A giant
/// `headers` map is attacker-chosen process memory; 64 is far beyond any
/// real deployment (issue #648). Re-exported by the per-transport modules
/// so config parsers can name the bound locally.
pub const MAX_EXTRA_HEADERS: usize = 64;

#[cfg(feature = "crypto")]
pub(crate) mod crypto;

mod error;

#[cfg(any(feature = "reality", feature = "restls", feature = "jls"))]
pub(crate) mod tls_record;

#[cfg(feature = "anytls")]
pub mod anytls;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(all(feature = "tls", feature = "reality"))]
mod reality_hello;
#[cfg(all(feature = "tls", feature = "reality"))]
pub mod reality_mirror;
#[cfg(all(feature = "tls", feature = "reality"))]
pub mod reality_server;
#[cfg(all(feature = "tls", feature = "reality"))]
mod reality_tls;

#[cfg(all(test, feature = "reality"))]
mod test_alloc;

#[cfg(feature = "ws")]
pub mod ws;

#[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
pub mod h2_common;

#[cfg(feature = "grpc")]
pub mod grpc;

#[cfg(feature = "h2")]
pub mod h2;

#[cfg(feature = "httpupgrade")]
pub mod httpupgrade;

#[cfg(feature = "xhttp")]
pub mod xhttp;

/// Shared TLS-record assembly / outbox machinery for the record-framed
/// SIP003 transports (`shadow_tls`, `restls`, `jls`).
#[cfg(any(
    feature = "shadow-tls",
    feature = "restls",
    feature = "jls",
    feature = "kcptun"
))]
mod record_io;

/// shadow-tls client transport (v1/v2/v3) — real cover TLS handshake over
/// a sniffer/patcher shim, then record-framed data.  Used by the
/// `shadow-tls` Shadowsocks plugin in `meow-proxy`.
#[cfg(feature = "shadow-tls")]
pub mod shadow_tls;

/// restls client transport — a record-level TLS client whose session_id
/// authenticates the restls relay; post-handshake data rides tagged
/// records shaped by the record script.  Used by the `restls`
/// Shadowsocks plugin in `meow-proxy`.
#[cfg(feature = "restls")]
pub mod restls;

/// jls client transport — a record-level TLS 1.3 client whose
/// ClientHello/ServerHello `random` fields carry sealed credential blobs;
/// post-handshake data is plain TLS application records.  Used by the
/// `jls` Shadowsocks plugin in meow-proxy. Built on `restls`'s shared
/// tls13 driver.
#[cfg(feature = "jls")]
pub mod jls;

/// SIP004 simple-obfs HTTP/TLS obfuscation codec (client +, later, server).
/// Gated by the `simple-obfs` feature; see [`simple_obfs::client`] for the
/// outbound (proxy-client) wrappers used by the SS / Snell adapters.
#[cfg(feature = "simple-obfs")]
pub mod simple_obfs;

/// `SocketIo` — the connected-datagram endpoint abstraction shared by the
/// QUIC/UDP transports: `kcptun`'s KCP stream and `meow-proxy`'s hysteria2 /
/// trusttunnel-h3 QUIC drivers. Gated by the `datagram` feature (kcptun
/// implies it) so the QUIC drivers need none of kcptun's crypto deps.
#[cfg(feature = "datagram")]
pub mod datagram;

/// kcptun SS-plugin transport (issue #533): a kcp-go wire-compatible
/// KCP-over-UDP stream plus the crypt/FEC/snappy packet layers.
/// Gated by the `kcptun` feature; the smux session and client pool live
/// in `meow-proxy`.
#[cfg(feature = "kcptun")]
pub mod kcptun;

/// A duplex byte stream — the currency passed between transport layers.
///
/// Blanket-implemented for every `T: AsyncRead + AsyncWrite + Unpin + Send + Sync`,
/// so `TcpStream`, `TlsStream<…>`, `WebSocketStream<…>`, etc. all qualify.
///
/// `Sync` is required (in addition to ADR-0001's `Send`) so that a
/// `Box<dyn Stream>` can satisfy `ProxyConn` in `meow-proxy`, which
/// requires `Sync` for connection-table access.  All concrete stream types
/// we use (`TcpStream`, `TlsStream`, `WsStream`) are `Sync`; the bound
/// adds no real restriction in practice.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Sync + Any {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + Any> Stream for T {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Whether `stream` can later switch to raw passthrough — a REALITY or
/// BoringSSL TLS stream from [`tls::TlsLayer`], not wrapped by any other
/// layer.  Side-effect free; XTLS-Vision uses it to pick its final
/// uplink padding command before committing to a switch.
pub fn supports_raw_passthrough(stream: &mut dyn Stream) -> bool {
    #[cfg(feature = "tls")]
    {
        let any = stream.as_any_mut();
        #[cfg(feature = "reality")]
        {
            if any.is::<reality_tls::RealityTlsStream>() {
                return true;
            }
        }
        if any.is::<tls::boring_stream::BoringTlsStream>() {
            return true;
        }
    }

    let _ = stream;
    false
}

pub fn enable_raw_passthrough(stream: &mut dyn Stream) -> bool {
    let read = enable_raw_read_passthrough(stream);
    let write = enable_raw_write_passthrough(stream);
    read || write
}

/// Switch a TLS stream's reads, one-way, to the raw transport under it
/// (XTLS-Vision DIRECT). Plaintext already decrypted from the current record is
/// returned first. Returns `false` if the stream cannot switch (see
/// [`supports_raw_passthrough`]), if [`enable_bulk_read`] is already active, or
/// if bytes past the switch point were already buffered inside TLS.
pub fn enable_raw_read_passthrough(stream: &mut dyn Stream) -> bool {
    #[cfg(feature = "tls")]
    {
        let any = stream.as_any_mut();
        #[cfg(feature = "reality")]
        {
            if let Some(reality) = any.downcast_mut::<reality_tls::RealityTlsStream>() {
                return reality.enable_raw_read_passthrough();
            }
        }
        if let Some(boring) = any.downcast_mut::<tls::boring_stream::BoringTlsStream>() {
            return boring.enable_raw_read_passthrough();
        }
    }

    let _ = stream;
    false
}

/// Switch a TLS stream's writes, one-way, to the raw transport under it
/// (XTLS-Vision DIRECT); shutdown then closes the transport without a
/// TLS close_notify.  `false` if the stream cannot switch (see
/// [`supports_raw_passthrough`]) or the backend still holds a sealed write
/// it cannot order before the raw bytes — BoringSSL refuses there, while
/// the REALITY record layer always accepts: its pending ciphertext drains
/// ahead of the first raw byte on every write path.
pub fn enable_raw_write_passthrough(stream: &mut dyn Stream) -> bool {
    #[cfg(feature = "tls")]
    {
        let any = stream.as_any_mut();
        #[cfg(feature = "reality")]
        {
            if let Some(reality) = any.downcast_mut::<reality_tls::RealityTlsStream>() {
                return reality.enable_raw_write_passthrough();
            }
        }
        if let Some(boring) = any.downcast_mut::<tls::boring_stream::BoringTlsStream>() {
            return boring.enable_raw_write_passthrough();
        }
    }

    let _ = stream;
    false
}

/// Opt in to multi-record bulk decryption per `poll_read` on a TLS/REALITY
/// stream once the caller guarantees [`enable_raw_read_passthrough`] will
/// never be requested on this connection (for example after Vision's
/// `PaddingCommand::End`, or on non-Vision TLS connections).
pub fn enable_bulk_read(stream: &mut dyn Stream) -> bool {
    #[cfg(feature = "tls")]
    {
        let any = stream.as_any_mut();
        #[cfg(feature = "reality")]
        {
            if let Some(reality) = any.downcast_mut::<reality_tls::RealityTlsStream>() {
                return reality.enable_bulk_read();
            }
        }
        if let Some(boring) = any.downcast_mut::<tls::boring_stream::BoringTlsStream>() {
            return boring.enable_bulk_read();
        }
    }

    let _ = stream;
    false
}

/// Write half returned by [`try_split_stream`], optionally exposing zero-copy
/// [`bytes::BytesMut`] writes without breaking `meow-transport`'s leaf status.
pub trait SplitStreamWrite: AsyncWrite + Unpin + Send {
    fn supports_write_bytes(&self) -> bool {
        false
    }

    fn poll_write_bytes(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _bytes: &mut Option<bytes::BytesMut>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "SplitStreamWrite does not support WriteBytes",
        )))
    }
}

impl SplitStreamWrite for tokio::net::tcp::OwnedWriteHalf {}

/// Owned, lock-free read and write halves returned by [`try_split_stream`].
pub type SplitStream = (Box<dyn AsyncRead + Unpin + Send>, Box<dyn SplitStreamWrite>);

#[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
pub(crate) type PollWriteBytesFn = fn(
    &mut dyn Any,
    &mut std::task::Context<'_>,
    &mut Option<bytes::BytesMut>,
) -> std::task::Poll<std::io::Result<()>>;

#[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
pub(crate) type IntoSplitStreamFn = fn(Box<dyn Stream>) -> SplitStream;

#[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
pub(crate) struct DynamicStreamHooks {
    pub is_instance: fn(&dyn Any) -> bool,
    pub poll_write_bytes: PollWriteBytesFn,
    pub into_split: IntoSplitStreamFn,
}

#[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
static H2_STREAM_HOOKS: std::sync::OnceLock<DynamicStreamHooks> = std::sync::OnceLock::new();

#[cfg(feature = "xhttp")]
static XHTTP_STREAM_HOOKS: std::sync::OnceLock<DynamicStreamHooks> = std::sync::OnceLock::new();

#[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
#[inline]
pub(crate) fn register_h2_stream_hooks(hooks: DynamicStreamHooks) {
    if H2_STREAM_HOOKS.get().is_none() {
        let _ = H2_STREAM_HOOKS.set(hooks);
    }
}

#[cfg(feature = "xhttp")]
#[inline]
pub(crate) fn register_xhttp_stream_hooks(hooks: DynamicStreamHooks) {
    if XHTTP_STREAM_HOOKS.get().is_none() {
        let _ = XHTTP_STREAM_HOOKS.set(hooks);
    }
}

/// Whether `stream` supports zero-copy [`poll_write_bytes`] submission.
pub fn supports_write_bytes(stream: &dyn Stream) -> bool {
    let any = stream.as_any();
    #[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
    if H2_STREAM_HOOKS
        .get()
        .is_some_and(|hooks| (hooks.is_instance)(any))
    {
        return true;
    }
    #[cfg(feature = "xhttp")]
    if XHTTP_STREAM_HOOKS
        .get()
        .is_some_and(|hooks| (hooks.is_instance)(any))
    {
        return true;
    }
    let _ = any;
    false
}

/// Zero-copy [`bytes::BytesMut`] write path for transport streams that frame
/// `Bytes` directly (`H2Stream`, `XhttpSplitStream`).
pub fn poll_write_bytes(
    stream: &mut dyn Stream,
    cx: &mut std::task::Context<'_>,
    bytes: &mut Option<bytes::BytesMut>,
) -> std::task::Poll<std::io::Result<()>> {
    let any = stream.as_any_mut();
    #[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
    if let Some(hooks) = H2_STREAM_HOOKS.get() {
        if (hooks.is_instance)(any) {
            return (hooks.poll_write_bytes)(any, cx, bytes);
        }
    }
    #[cfg(feature = "xhttp")]
    if let Some(hooks) = XHTTP_STREAM_HOOKS.get() {
        if (hooks.is_instance)(any) {
            return (hooks.poll_write_bytes)(any, cx, bytes);
        }
    }
    let _ = (any, cx, bytes);
    std::task::Poll::Ready(Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "stream does not support poll_write_bytes",
    )))
}

/// Side-effect-free predicate reporting whether [`try_split_stream`] can split
/// `stream` into independent read and write halves without locking.
pub fn can_split_stream(stream: &dyn Stream) -> bool {
    let any = stream.as_any();
    #[cfg(all(feature = "tls", feature = "reality"))]
    if let Some(reality) = any.downcast_ref::<reality_tls::RealityTlsStream>() {
        return reality.can_split();
    }
    #[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
    if H2_STREAM_HOOKS
        .get()
        .is_some_and(|hooks| (hooks.is_instance)(any))
    {
        return true;
    }
    #[cfg(feature = "xhttp")]
    if XHTTP_STREAM_HOOKS
        .get()
        .is_some_and(|hooks| (hooks.is_instance)(any))
    {
        return true;
    }
    any.is::<tokio::net::TcpStream>()
}

/// Split `stream` into lock-free read and write halves when its transport layer
/// keeps read and write state disjoint (`TcpStream`, `RealityTlsStream`,
/// `H2Stream`, `XhttpSplitStream`).
/// Returns `Err(stream)` untouched when the stream cannot be split.
pub fn try_split_stream(
    stream: Box<dyn Stream>,
) -> std::result::Result<SplitStream, Box<dyn Stream>> {
    // Deref explicitly: `Box<dyn Stream>` itself implements `Stream` via the
    // blanket impl, so `stream.as_any()` / `stream.into_any()` without `(*stream)`
    // / `<dyn Stream>::into_any` would inspect the `Box` type instead of the inner stream.
    if (*stream).as_any().is::<tokio::net::TcpStream>() {
        let tcp = <dyn Stream>::into_any(stream)
            .downcast::<tokio::net::TcpStream>()
            .expect("type checked above");
        let (r, w) = tcp.into_split();
        return Ok((Box::new(r), Box::new(w)));
    }
    #[cfg(all(feature = "tls", feature = "reality"))]
    if (*stream).as_any().is::<reality_tls::RealityTlsStream>() {
        let reality = <dyn Stream>::into_any(stream)
            .downcast::<reality_tls::RealityTlsStream>()
            .expect("type checked above");
        return reality.into_split();
    }
    #[cfg(any(feature = "grpc", feature = "h2", feature = "xhttp"))]
    if let Some(hooks) = H2_STREAM_HOOKS.get() {
        if (hooks.is_instance)((*stream).as_any()) {
            return Ok((hooks.into_split)(stream));
        }
    }
    #[cfg(feature = "xhttp")]
    if let Some(hooks) = XHTTP_STREAM_HOOKS.get() {
        if (hooks.is_instance)((*stream).as_any()) {
            return Ok((hooks.into_split)(stream));
        }
    }
    Err(stream)
}

/// A transport layer that wraps an inner [`Stream`] and produces a new one.
///
/// Implementations are cheap to clone (typically an `Arc<Config>` inside).
/// The trait is object-safe: `Box<dyn Transport>` is valid.
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    /// Wrap `inner` with this transport layer and return the upgraded stream.
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>>;

    /// A multiplexing layer (gRPC, xhttp over HTTP/2) can open a new
    /// logical stream on a connection an earlier [`Self::connect_shared`]
    /// established, skipping the dial and every layer beneath it (TCP,
    /// TLS/REALITY). `None`: nothing reusable — dial and connect as usual.
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        None
    }

    /// [`Self::connect`], and keep the connection it opens for
    /// [`Self::reuse`]. Plain `connect` never shares: a caller whose stream
    /// runs over a relay chain or another proxy, or a probe, uses that.
    async fn connect_shared(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        self.connect(inner).await
    }

    /// Forget the connection kept for [`Self::reuse`].
    fn reset(&self) {}

    /// Concrete-type downcast for observational reads (e.g. the baked
    /// uTLS fingerprint a `TlsLayer` carries, issue #974). Layers that do
    /// not expose anything keep the default.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// Crate-level `Result` alias.  Errors are always [`TransportError`].
pub type Result<T> = std::result::Result<T, TransportError>;
