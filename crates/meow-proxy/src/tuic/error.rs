//! TUIC error type.

/// Errors produced by the TUIC client.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Socket / runtime I/O failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// QUIC transport failure.
    #[error("quic: {0}")]
    Quic(String),
    /// TLS configuration or handshake failure.
    #[error("tls: {0}")]
    Tls(String),
    /// Invalid configuration.
    #[error("config: {0}")]
    Config(String),
    /// Server address resolution failure.
    #[error("resolve: {0}")]
    Resolve(String),
    /// Malformed protocol frame.
    #[error("protocol: {0}")]
    Protocol(String),
    /// Connection or stream is closed.
    #[error("closed")]
    Closed,
    /// Feature not supported by this build/configuration.
    #[error("not supported: {0}")]
    NotSupported(String),
}

impl Error {
    pub(crate) fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }

    pub(crate) fn tls(message: impl Into<String>) -> Self {
        Self::Tls(message.into())
    }

    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }

    pub(crate) fn quic(message: impl Into<String>) -> Self {
        Self::Quic(message.into())
    }
}

impl From<quiche::Error> for Error {
    fn from(value: quiche::Error) -> Self {
        Self::Quic(value.to_string())
    }
}

/// TUIC result alias.
pub type Result<T> = std::result::Result<T, Error>;
