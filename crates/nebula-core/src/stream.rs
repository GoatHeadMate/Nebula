//! Async stream, datagram, and metered bidirectional relay utilities.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::address::TargetAddr;
use crate::error::{NebulaError, Result};
use crate::tracker::TrafficStats;

/// Object-safe bidirectional async byte stream.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {}

/// Boxed dynamic proxy stream.
pub type ProxyStream = Box<dyn AsyncStream>;

/// UDP datagram payload with optional source and required destination addresses.
#[derive(Debug, Clone)]
pub struct Packet {
    /// Original source address, when known.
    pub src: Option<TargetAddr>,
    /// Target destination address.
    pub dst: TargetAddr,
    /// Raw datagram bytes.
    pub payload: Bytes,
}

/// Async datagram socket abstraction implemented by UDP-capable outbounds.
#[async_trait]
pub trait PacketConn: Send + Sync {
    /// Receives the next datagram.
    async fn recv_packet(&self) -> Result<Packet>;
    /// Sends a datagram to its destination address.
    async fn send_packet(&self, packet: Packet) -> Result<()>;
    /// Returns the local bound socket address, if applicable.
    fn local_addr(&self) -> Option<SocketAddr>;
    /// Closes the underlying datagram socket or association.
    async fn close(&self) -> Result<()>;
}

/// Stream wrapper that increments per-connection and global traffic counters on every I/O poll.
pub struct CountingStream<S> {
    inner: S,
    upload_counter: Arc<AtomicU64>,
    download_counter: Arc<AtomicU64>,
    global_stats: Option<Arc<TrafficStats>>,
}

impl<S> CountingStream<S> {
    /// Wraps `inner` to meter reads as download and writes as upload.
    pub fn new(
        inner: S,
        upload_counter: Arc<AtomicU64>,
        download_counter: Arc<AtomicU64>,
        global_stats: Option<Arc<TrafficStats>>,
    ) -> Self {
        Self {
            inner,
            upload_counter,
            download_counter,
            global_stats,
        }
    }

    /// Consumes the wrapper and returns the inner stream.
    pub fn into_inner(self) -> S {
        self.inner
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

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = (buf.filled().len() - before) as u64;
            if delta > 0 {
                self.download_counter.fetch_add(delta, Ordering::Relaxed);
                if let Some(stats) = &self.global_stats {
                    stats.add_download(delta);
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            let delta = *n as u64;
            self.upload_counter.fetch_add(delta, Ordering::Relaxed);
            if let Some(stats) = &self.global_stats {
                stats.add_upload(delta);
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Copies data bidirectionally between client stream `a` and upstream stream `b`.
///
/// Supports graceful half-close, per-read idle timeout, cancellation via `cancel_token`,
/// and live atomic metering (`a -> b` counted as upload, `b -> a` counted as download).
pub async fn copy_bidirectional_counted<A, B>(
    a: A,
    b: B,
    idle_timeout: Duration,
    upload_counter: Arc<AtomicU64>,
    download_counter: Arc<AtomicU64>,
    global_stats: Option<Arc<TrafficStats>>,
    cancel_token: CancellationToken,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let up_counter = Arc::clone(&upload_counter);
    let up_stats = global_stats.clone();
    let up_cancel = cancel_token.clone();
    let up_fut = async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let read_res = tokio::select! {
                _ = up_cancel.cancelled() => {
                    return Err(NebulaError::Closed("connection cancelled".into()));
                }
                res = timeout(idle_timeout, ar.read(&mut buf)) => {
                    match res {
                        Ok(inner) => inner.map_err(NebulaError::Io)?,
                        Err(_) => return Err(NebulaError::Timeout("upload idle timeout".into())),
                    }
                }
            };
            if read_res == 0 {
                let _ = bw.shutdown().await;
                break;
            }
            bw.write_all(&buf[..read_res]).await?;
            let delta = read_res as u64;
            total += delta;
            up_counter.fetch_add(delta, Ordering::Relaxed);
            if let Some(stats) = &up_stats {
                stats.add_upload(delta);
            }
        }
        Ok::<u64, NebulaError>(total)
    };

    let down_counter = Arc::clone(&download_counter);
    let down_stats = global_stats;
    let down_cancel = cancel_token;
    let down_fut = async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let read_res = tokio::select! {
                _ = down_cancel.cancelled() => {
                    return Err(NebulaError::Closed("connection cancelled".into()));
                }
                res = timeout(idle_timeout, br.read(&mut buf)) => {
                    match res {
                        Ok(inner) => inner.map_err(NebulaError::Io)?,
                        Err(_) => return Err(NebulaError::Timeout("download idle timeout".into())),
                    }
                }
            };
            if read_res == 0 {
                let _ = aw.shutdown().await;
                break;
            }
            aw.write_all(&buf[..read_res]).await?;
            let delta = read_res as u64;
            total += delta;
            down_counter.fetch_add(delta, Ordering::Relaxed);
            if let Some(stats) = &down_stats {
                stats.add_download(delta);
            }
        }
        Ok::<u64, NebulaError>(total)
    };

    let (up_res, down_res) = tokio::join!(up_fut, down_fut);
    let up = up_res?;
    let down = down_res?;
    Ok((up, down))
}
