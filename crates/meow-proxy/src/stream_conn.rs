//! [`StreamConn`] — a thin newtype that adapts `Box<dyn meow_transport::Stream>`
//! to the `ProxyConn` trait.
//!
//! `ProxyConn` requires `AsyncRead + AsyncWrite + Unpin + Send + Sync`.
//! `meow_transport::Stream` satisfies all of those, but an explicit `ProxyConn`
//! impl cannot be written in `meow-transport` (it doesn't know about
//! `ProxyConn`) nor in `meow-common` (it doesn't know about `Stream`).
//! The impl lives here — in the crate that sees both types — via this newtype.
//!
//! All transport-upgraded streams (`TlsLayer`, `WsLayer`, etc.) are boxed as
//! `Box<dyn Stream>` and then wrapped in `StreamConn` before being returned
//! from `dial_tcp`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::BytesMut;
use meow_common::{ConnWriteHalf, ProxyConn, WriteBytes};
use meow_transport::{SplitStreamWrite, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Wraps a transport-layer split write half as a [`ConnWriteHalf`], forwarding
/// zero-copy [`WriteBytes`] whenever the underlying transport supports it.
pub struct TransportWriteHalf(pub Box<dyn SplitStreamWrite>);

impl AsyncWrite for TransportWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl WriteBytes for TransportWriteHalf {
    fn poll_write_bytes(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_write_bytes(cx, bytes)
    }
}

impl ConnWriteHalf for TransportWriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        self.0
            .supports_write_bytes()
            .then_some(self as &mut dyn WriteBytes)
    }
}

/// Wraps a transport-layer stream as a `ProxyConn`.
pub struct StreamConn(pub Box<dyn Stream>);

impl StreamConn {
    pub fn boxed(stream: Box<dyn Stream>) -> Box<dyn ProxyConn> {
        if (*stream).as_any().is::<tokio::net::TcpStream>() {
            <dyn Stream>::into_any(stream)
                .downcast::<tokio::net::TcpStream>()
                .expect("checked TcpStream TypeId")
        } else {
            Box::new(Self(stream))
        }
    }
}

impl AsyncRead for StreamConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for StreamConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Unpin for StreamConn {}

impl WriteBytes for StreamConn {
    fn poll_write_bytes(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        meow_transport::poll_write_bytes(&mut *self.0, cx, bytes)
    }
}

impl ProxyConn for StreamConn {
    fn tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        (*self.0).as_any().downcast_ref::<tokio::net::TcpStream>()
    }

    fn has_owned_tcp_stream(&self) -> bool {
        (*self.0).as_any().is::<tokio::net::TcpStream>()
    }

    fn into_tcp_stream(self: Box<Self>) -> Option<Box<tokio::net::TcpStream>> {
        <dyn Stream>::into_any(self.0)
            .downcast::<tokio::net::TcpStream>()
            .ok()
    }

    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        meow_transport::supports_write_bytes(&*self.0).then_some(self as &mut dyn WriteBytes)
    }

    fn can_split(&self) -> bool {
        meow_transport::can_split_stream(&*self.0)
    }

    fn into_split(self: Box<Self>) -> Option<meow_common::SplitConn> {
        let (r, w) = meow_transport::try_split_stream(self.0).ok()?;
        Some((Box::new(r), Box::new(TransportWriteHalf(w))))
    }
}
