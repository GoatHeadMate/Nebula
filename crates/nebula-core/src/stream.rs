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
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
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
    copy_bidirectional_refs(
        a,
        b,
        idle_timeout,
        &upload_counter,
        &download_counter,
        global_stats.as_deref(),
        cancel_token,
    )
    .await
}

/// Lock-free single-future bidirectional relay borrowing traffic counters directly
/// to avoid `Arc` splits, `tokio::io::split` mutexes, and per-chunk global atomic writes.
pub async fn copy_bidirectional_refs<A, B>(
    mut a: A,
    mut b: B,
    idle_timeout: Duration,
    upload_counter: &AtomicU64,
    download_counter: &AtomicU64,
    global_stats: Option<&TrafficStats>,
    cancel_token: CancellationToken,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut up = DirectionState::new(upload_counter, global_stats, true, "upload");
    let mut down = DirectionState::new(download_counter, global_stats, false, "download");

    let relay_fut = async {
        let mut up_timer = std::pin::pin!(None::<Sleep>);
        let mut down_timer = std::pin::pin!(None::<Sleep>);
        std::future::poll_fn(|cx| {
            let up_ready = if up.done {
                true
            } else {
                match up.poll_transfer(&mut a, &mut b, &mut up_timer, idle_timeout, cx) {
                    Poll::Ready(Ok(())) => true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => false,
                }
            };
            let down_ready = if down.done {
                true
            } else {
                match down.poll_transfer(&mut b, &mut a, &mut down_timer, idle_timeout, cx) {
                    Poll::Ready(Ok(())) => true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => false,
                }
            };
            if up_ready && down_ready {
                Poll::Ready(Ok((up.total, down.total)))
            } else {
                Poll::Pending
            }
        })
        .await
    };

    tokio::select! {
        biased;
        _ = cancel_token.cancelled() => Err(NebulaError::Closed("connection cancelled".into())),
        result = relay_fut => result,
    }
}

const INITIAL_RELAY_BUFFER: usize = 4096;
const MAX_RELAY_BUFFER: usize = 32 * 1024;
const GLOBAL_FLUSH_THRESHOLD: u64 = 256 * 1024;
const MAX_PUMP_ITERS: usize = 16;

struct DirectionState<'a> {
    buf: Vec<u8>,
    pos: usize,
    cap: usize,
    grow_pending: bool,
    total: u64,
    pending_global: u64,
    done: bool,
    shutting_down: bool,
    counter: &'a AtomicU64,
    global_stats: Option<&'a TrafficStats>,
    is_upload: bool,
    direction: &'static str,
}

impl<'a> DirectionState<'a> {
    fn new(
        counter: &'a AtomicU64,
        global_stats: Option<&'a TrafficStats>,
        is_upload: bool,
        direction: &'static str,
    ) -> Self {
        Self {
            buf: vec![0; INITIAL_RELAY_BUFFER],
            pos: 0,
            cap: 0,
            grow_pending: false,
            total: 0,
            pending_global: 0,
            done: false,
            shutting_down: false,
            counter,
            global_stats,
            is_upload,
            direction,
        }
    }

    #[inline]
    fn flush_global(&mut self) {
        if self.pending_global > 0 {
            if let Some(stats) = self.global_stats {
                let shard = (self.counter as *const AtomicU64 as usize) >> 4;
                if self.is_upload {
                    stats.add_upload_sharded(shard, self.pending_global);
                } else {
                    stats.add_download_sharded(shard, self.pending_global);
                }
            }
            self.pending_global = 0;
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        timer: &mut Pin<&mut Option<Sleep>>,
        idle: Duration,
        cx: &mut Context<'_>,
    ) -> Poll<Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        for _ in 0..MAX_PUMP_ITERS {
            if self.pos < self.cap {
                match Pin::new(&mut *writer).poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        self.flush_global();
                        return Poll::Ready(Err(NebulaError::Io(io::Error::from(
                            io::ErrorKind::WriteZero,
                        ))));
                    }
                    Poll::Ready(Ok(w)) => {
                        self.pos += w;
                        let delta = w as u64;
                        self.total += delta;
                        self.counter.fetch_add(delta, Ordering::Relaxed);
                        self.pending_global += delta;
                        if self.pending_global >= GLOBAL_FLUSH_THRESHOLD {
                            self.flush_global();
                        }
                        if self.pos == self.cap {
                            self.pos = 0;
                            self.cap = 0;
                            if self.grow_pending {
                                let next = (self.buf.len() * 4).min(MAX_RELAY_BUFFER);
                                self.buf.resize(next, 0);
                                self.grow_pending = false;
                            }
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        self.flush_global();
                        return Poll::Ready(Err(NebulaError::Io(e)));
                    }
                    Poll::Pending => {
                        self.flush_global();
                        return Poll::Pending;
                    }
                }
            }

            if self.shutting_down {
                return match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                        self.flush_global();
                        self.done = true;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Pending => {
                        self.flush_global();
                        Poll::Pending
                    }
                };
            }

            let mut read_buf = ReadBuf::new(&mut self.buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    if timer.is_some() {
                        timer.as_mut().set(None);
                    }
                    let n = read_buf.filled().len();
                    if n == 0 {
                        self.shutting_down = true;
                    } else {
                        self.pos = 0;
                        self.cap = n;
                        if n == self.buf.len() && n < MAX_RELAY_BUFFER {
                            self.grow_pending = true;
                        }
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.flush_global();
                    return Poll::Ready(Err(NebulaError::Io(e)));
                }
                Poll::Pending => {
                    self.flush_global();
                    if timer.is_none() {
                        timer.as_mut().set(Some(sleep(idle)));
                    }
                    if let Some(deadline) = timer.as_mut().as_pin_mut()
                        && deadline.poll(cx).is_ready()
                    {
                        return Poll::Ready(Err(NebulaError::Timeout(format!(
                            "{} idle timeout",
                            self.direction
                        ))));
                    }
                    return Poll::Pending;
                }
            }
        }
        self.flush_global();
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Drop for DirectionState<'_> {
    fn drop(&mut self) {
        self.flush_global();
    }
}
