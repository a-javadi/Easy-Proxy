//! `TcpStream` wrapper that preserves any unread trailing bytes received during a proxy handshake
//! (e.g., server-first bytes arriving in the same segment as an HTTP `200 Connection Established` response).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

pub struct ProxyStream {
    inner: TcpStream,
    prefix: Vec<u8>,
    prefix_pos: usize,
}

impl ProxyStream {
    pub fn new(inner: TcpStream, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            prefix_pos: 0,
        }
    }

    pub fn get_ref(&self) -> &TcpStream {
        &self.inner
    }

    /// Prepends unread trailing bytes returned by a nested proxy handshake (e.g. HTTP CONNECT
    /// inside a multi-hop proxy chain) ahead of any previously buffered bytes.
    pub fn prepend_prefix(&mut self, extra: Vec<u8>) {
        if extra.is_empty() {
            return;
        }
        if self.prefix_pos >= self.prefix.len() {
            self.prefix = extra;
            self.prefix_pos = 0;
        } else {
            let mut combined =
                Vec::with_capacity(extra.len() + (self.prefix.len() - self.prefix_pos));
            combined.extend_from_slice(&extra);
            combined.extend_from_slice(&self.prefix[self.prefix_pos..]);
            self.prefix = combined;
            self.prefix_pos = 0;
        }
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix_pos < self.prefix.len() {
            let remaining = &self.prefix[self.prefix_pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.prefix_pos += to_copy;
            if self.prefix_pos == self.prefix.len() {
                self.prefix.clear();
                self.prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
