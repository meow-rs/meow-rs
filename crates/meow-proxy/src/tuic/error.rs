#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("quic: {0}")]
    Quic(String),
    #[error("tls: {0}")]
    Tls(String),
    #[error("config: {0}")]
    Config(String),
    #[error("resolve: {0}")]
    Resolve(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("closed")]
    Closed,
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

pub type Result<T> = std::result::Result<T, Error>;
