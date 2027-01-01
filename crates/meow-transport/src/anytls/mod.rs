//! Stream-only AnyTLS transport codec, multiplexed session, and checkout pool.

pub mod padding;
mod pool;
pub mod session;
pub mod uot;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub use padding::{PaddingFactory, SharedPaddingFactory, CHECK_MARK, DEFAULT_PADDING_SCHEME};
pub use pool::{Client, PooledStream, SessionPoolConfig, UDP_OVER_TCP_MAGIC_ADDR};
pub use session::{
    Session, SessionHeartbeatConfig, Stream, StreamIo, StreamReadGuard, StreamReadHalf,
    StreamWriteHalf, MAX_FRAME_PAYLOAD,
};

pub const HEADER_OVERHEAD_SIZE: usize = 7;

#[derive(Error, Debug)]
pub enum AnyTlsError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("Protocol error: {0}")]
    Protocol(String),
    #[error("Authentication failed")]
    AuthenticationFailed,
    #[error("Stream not found: {0}")]
    StreamNotFound(u32),
    #[error("Session closed")]
    SessionClosed,
    #[error("Stream closed")]
    StreamClosed,
    #[error("Invalid frame: {0}")]
    InvalidFrame(String),
    #[error("Padding scheme error: {0}")]
    PaddingScheme(String),
    #[error("Configuration error: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, AnyTlsError>;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Waste = 0,
    Syn = 1,
    Push = 2,
    Fin = 3,
    Settings = 4,
    Alert = 5,
    UpdatePaddingScheme = 6,
    SynAck = 7,
    HeartRequest = 8,
    HeartResponse = 9,
    ServerSettings = 10,
}

impl From<u8> for Command {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Syn,
            2 => Self::Push,
            3 => Self::Fin,
            4 => Self::Settings,
            5 => Self::Alert,
            6 => Self::UpdatePaddingScheme,
            7 => Self::SynAck,
            8 => Self::HeartRequest,
            9 => Self::HeartResponse,
            10 => Self::ServerSettings,
            _ => Self::Waste,
        }
    }
}

impl From<Command> for u8 {
    fn from(cmd: Command) -> Self {
        cmd as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub cmd: Command,
    pub stream_id: u32,
    pub data: Bytes,
}

impl Frame {
    pub fn new(cmd: Command, stream_id: u32) -> Self {
        Self {
            cmd,
            stream_id,
            data: Bytes::new(),
        }
    }

    pub fn with_data(cmd: Command, stream_id: u32, data: Bytes) -> Self {
        Self {
            cmd,
            stream_id,
            data,
        }
    }

    pub fn control(cmd: Command, stream_id: u32) -> Self {
        Self::new(cmd, stream_id)
    }

    pub fn data(stream_id: u32, data: Bytes) -> Self {
        Self::with_data(Command::Push, stream_id, data)
    }
}

#[derive(Debug, Clone, Default)]
pub struct StringMap {
    entries: Vec<(String, String)>,
}

impl StringMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_bytes(raw: &[u8]) -> Self {
        let text = String::from_utf8_lossy(raw);
        let mut map = Self::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k, v);
            }
        }
        map
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let k = key.into();
        let v = value.into();
        if let Some((_, slot)) = self.entries.iter_mut().find(|(ek, _)| *ek == k) {
            *slot = v;
        } else {
            self.entries.push((k, v));
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find_map(|(k, v)| (k == key).then_some(v.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn into_vec(self) -> Vec<(String, String)> {
        self.entries
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        for (i, (k, v)) in self.entries.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        out.into_bytes()
    }
}

pub type UserMap = HashMap<[u8; 32], String>;

pub fn hash_password(password: &str) -> [u8; 32] {
    crate::crypto::sha256(password.as_bytes())
}

async fn drain_padding0<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut len_bytes = [0u8; 2];
    reader.read_exact(&mut len_bytes).await?;
    let mut remaining = u16::from_be_bytes(len_bytes) as usize;
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let n = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..n]).await?;
        remaining -= n;
    }
    Ok(())
}

pub async fn authenticate_user<R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &UserMap,
) -> Result<String> {
    let mut password_hash = [0u8; 32];
    reader.read_exact(&mut password_hash).await?;

    let mut matched: Option<&str> = None;
    for (digest, name) in users {
        if bool::from(password_hash.ct_eq(digest)) {
            matched = Some(name.as_str());
        }
    }
    let user = matched.map(str::to_owned);
    drain_padding0(reader).await?;
    user.ok_or(AnyTlsError::AuthenticationFailed)
}

pub async fn authenticate_client<R: AsyncRead + Unpin>(
    reader: &mut R,
    expected_password_hash: &[u8; 32],
    _padding_factory: &Arc<PaddingFactory>,
) -> Result<()> {
    let mut password_hash = [0u8; 32];
    reader.read_exact(&mut password_hash).await?;
    let ok = bool::from(password_hash.ct_eq(expected_password_hash));
    drain_padding0(reader).await?;
    if !ok {
        return Err(AnyTlsError::AuthenticationFailed);
    }
    Ok(())
}

pub async fn send_authentication<W: AsyncWrite + Unpin>(
    writer: &mut W,
    password_hash: &[u8; 32],
    padding_factory: &Arc<PaddingFactory>,
) -> Result<()> {
    let sizes = padding_factory.generate_record_payload_sizes(0);
    let padding_len = sizes.first().copied().unwrap_or(0).max(0) as u16;

    // Coalesce into a single write so TLS emits a single record on the wire
    // (upstream `anytls-go` / `sing-anytls` authenticates via one `ReadOnceFrom`).
    let mut buf = Vec::with_capacity(32 + 2 + usize::from(padding_len));
    buf.extend_from_slice(password_hash);
    buf.extend_from_slice(&padding_len.to_be_bytes());
    if padding_len > 0 {
        buf.resize(buf.len() + usize::from(padding_len), 0);
    }
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

pub type TlsConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn crate::Stream>>> + Send + 'a>>;

pub trait TlsConnect: Send + Sync {
    fn connect_stream(&self, stream: Box<dyn crate::Stream>) -> TlsConnectFuture<'_>;
}

pub type TransportDialFuture<'a> =
    Pin<Box<dyn Future<Output = std::io::Result<Box<dyn crate::Stream>>> + Send + 'a>>;

pub trait TransportDialer: Send + Sync {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> TransportDialFuture<'a>;
}

pub mod client {
    pub use super::pool::{Client, PooledStream, SessionPoolConfig, UDP_OVER_TCP_MAGIC_ADDR};
}

pub mod protocol {
    pub use super::{Command, Frame, HEADER_OVERHEAD_SIZE};
}

pub mod util {
    pub use super::{
        authenticate_client, authenticate_user, hash_password, send_authentication, AnyTlsError,
        Result, StringMap, UserMap,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct WriteRecorder {
        writes: Vec<Vec<u8>>,
    }

    impl AsyncWrite for WriteRecorder {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn auth_single_write_and_full_padding_drain_on_failure() {
        let pw_hash = hash_password("secret");
        let padding = PaddingFactory::default();
        let mut rec = WriteRecorder::default();
        send_authentication(&mut rec, &pw_hash, &padding)
            .await
            .unwrap();
        assert_eq!(rec.writes.len(), 1);
        assert_eq!(rec.writes[0].len(), 32 + 2 + 30);

        let mut cur = io::Cursor::new(rec.writes[0].clone());
        authenticate_client(&mut cur, &pw_hash, &padding)
            .await
            .unwrap();

        let mut users = UserMap::new();
        users.insert(pw_hash, "alice".into());
        let mut bad = Vec::new();
        bad.extend_from_slice(&hash_password("wrong"));
        bad.extend_from_slice(&16u16.to_be_bytes());
        bad.extend_from_slice(&[0x55; 16]);
        let mut cur = io::Cursor::new(bad);
        assert!(matches!(
            authenticate_user(&mut cur, &users).await,
            Err(AnyTlsError::AuthenticationFailed)
        ));
        assert_eq!(cur.position() as usize, 32 + 2 + 16);
    }
}
