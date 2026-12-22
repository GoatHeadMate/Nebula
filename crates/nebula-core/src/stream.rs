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
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Sleep, sleep};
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
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);

    // Register one cancellation waiter for the entire relay, including blocked writes.
    tokio::select! {
        biased;
        _ = cancel_token.cancelled() => Err(NebulaError::Closed("connection cancelled".into())),
        result = async {
            let stats = global_stats.as_deref();
            let (up, down) = tokio::join!(
                relay_one(ar, bw, idle_timeout, &upload_counter, |n| {
                    if let Some(s) = stats { s.add_upload(n); }
                }, "upload"),
                relay_one(br, aw, idle_timeout, &download_counter, |n| {
                    if let Some(s) = stats { s.add_download(n); }
                }, "download")
            );
            Ok((up?, down?))
        } => result,
    }
}

async fn relay_one(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    idle: Duration,
    counter: &AtomicU64,
    add_global: impl Fn(u64),
    direction: &str,
) -> Result<u64> {
    // Idle tunnels and small requests stay small. Grow only the busy direction
    // and only after a full read, so streaming transfers amortize I/O calls.
    const MAX_BUFFER: usize = 32 * 1024;
    let mut buf = vec![0; 4096];
    let mut total = 0;
    loop {
        let n = read_with_idle_timeout(&mut reader, &mut buf, idle, direction).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
        counter.fetch_add(n as u64, Ordering::Relaxed);
        add_global(n as u64);
        if n == buf.len() && n < MAX_BUFFER {
            buf.resize((n * 4).min(MAX_BUFFER), 0);
        }
    }
}

/// Fast reads need neither a clock lookup nor a timer registration. Once
/// blocked, retain the same deadline even if the other direction wakes us.
async fn read_with_idle_timeout(
    reader: &mut (impl AsyncRead + Unpin),
    buf: &mut [u8],
    idle: Duration,
    direction: &str,
) -> Result<usize> {
    let mut timer = std::pin::pin!(None::<Sleep>);
    std::future::poll_fn(|cx| {
        let mut read_buf = ReadBuf::new(buf);
        if Pin::new(&mut *reader)
            .poll_read(cx, &mut read_buf)?
            .is_ready()
        {
            return Poll::Ready(Ok(read_buf.filled().len()));
        }
        if timer.is_none() {
            timer.as_mut().set(Some(sleep(idle)));
        }
        if let Some(deadline) = timer.as_mut().as_pin_mut()
            && deadline.poll(cx).is_ready()
        {
            return Poll::Ready(Err(NebulaError::Timeout(format!(
                "{direction} idle timeout"
            ))));
        }
        Poll::Pending
    })
    .await
}
