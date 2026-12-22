//! Non-destructive buffered stream wrapper for lossless protocol sniffing.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use nebula_core::{NebulaError, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::timeout;

/// Stream wrapper that buffers peeked bytes and replays them verbatim on subsequent reads.
pub struct PeekStream<S> {
    inner: S,
    buffer: BytesMut,
}

impl<S> PeekStream<S> {
    /// Wraps `inner` with an empty peek buffer.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            buffer: BytesMut::new(),
        }
    }

    /// Returns the currently buffered bytes without consuming them.
    pub fn buffered(&self) -> &[u8] {
        &self.buffer
    }

    /// Consumes the wrapper and returns the inner stream and any unread peeked bytes.
    pub fn into_parts(self) -> (S, BytesMut) {
        (self.inner, self.buffer)
    }

    /// Returns a reference to the inner stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns a mutable reference to the inner stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> PeekStream<S> {
    /// Attempts to read additional bytes up to `max_len` total buffered bytes within `wait`.
    ///
    /// Returns the total buffered slice available so far. On EOF, returns the bytes already read.
    pub async fn peek_bytes(&mut self, max_len: usize, wait: Duration) -> Result<&[u8]> {
        if self.buffer.len() < max_len {
            let remaining = max_len - self.buffer.len();
            let mut tmp = vec![0u8; remaining.min(8192)];
            match timeout(wait, self.inner.read(&mut tmp)).await {
                Ok(Ok(n)) => {
                    if n > 0 {
                        self.buffer.extend_from_slice(&tmp[..n]);
                    }
                }
                Ok(Err(e)) => return Err(NebulaError::Io(e)),
                Err(_) => return Err(NebulaError::Timeout("sniffer peek timeout".into())),
            }
        }
        Ok(&self.buffer)
    }

    /// Reads at least one more chunk into the internal buffer if `self.buffer.len() < max_len`.
    pub async fn peek_more(&mut self, max_len: usize, wait: Duration) -> Result<usize> {
        let before = self.buffer.len();
        if before >= max_len {
            return Ok(0);
        }
        let mut tmp = vec![0u8; (max_len - before).min(8192)];
        match timeout(wait, self.inner.read(&mut tmp)).await {
            Ok(Ok(0)) => Ok(0),
            Ok(Ok(n)) => {
                self.buffer.extend_from_slice(&tmp[..n]);
                Ok(n)
            }
            Ok(Err(e)) => Err(NebulaError::Io(e)),
            Err(_) => Err(NebulaError::Timeout("sniffer peek timeout".into())),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PeekStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.buffer.is_empty() {
            let to_copy = buf.remaining().min(self.buffer.len());
            buf.put_slice(&self.buffer[..to_copy]);
            self.buffer.advance(to_copy);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PeekStream<S> {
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
