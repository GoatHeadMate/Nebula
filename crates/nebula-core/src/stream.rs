//! Async stream, datagram, and metered bidirectional relay utilities.

use std::future::Future;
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
use tokio::time::{Instant as TokioInstant, Sleep, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::address::TargetAddr;
use crate::buffer::{ScratchGuard, checkout_scratch};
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
/// Supports graceful half-close, connection-level shared idle timeout, independent
/// per-direction write-block protection, cancellation via `cancel_token`, and live
/// atomic metering (`a -> b` counted as upload, `b -> a` counted as download).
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
        cancel_token.cancelled(),
    )
    .await
}

/// Lock-free single-future bidirectional relay borrowing traffic counters directly
/// to avoid `Arc` splits, `tokio::io::split` mutexes, and per-chunk global atomic writes.
///
/// Uses a thread-local 64 KiB scratch buffer so idle connections hold zero relay buffer
/// memory; per-connection buffers are allocated only when a write is partial or pending.
///
/// Idle timeout is tracked at connection level: effective progress in either direction
/// refreshes the shared `last_activity` timestamp while half-close semantics remain intact.
/// Each direction also keeps independent write-block protection so a stalled writer times
/// out even if the opposite direction continues transferring data.
pub async fn copy_bidirectional_refs<A, B, C>(
    mut a: A,
    mut b: B,
    idle_timeout: Duration,
    upload_counter: &AtomicU64,
    download_counter: &AtomicU64,
    global_stats: Option<&TrafficStats>,
    cancel_fut: C,
) -> Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
    C: Future<Output = ()>,
{
    let mut up = DirectionState::new(upload_counter, global_stats, true, "upload");
    let mut down = DirectionState::new(download_counter, global_stats, false, "download");

    let relay_fut = async {
        let mut last_activity = TokioInstant::now();
        let mut idle_timer = std::pin::pin!(None::<Sleep>);
        let mut up_write_timer = std::pin::pin!(None::<Sleep>);
        let mut down_write_timer = std::pin::pin!(None::<Sleep>);

        std::future::poll_fn(|cx| {
            let mut made_progress = false;
            let mut yielded = false;

            let up_ready = if up.done {
                true
            } else {
                match up.poll_transfer(
                    &mut a,
                    &mut b,
                    &mut up_write_timer,
                    idle_timeout,
                    &mut made_progress,
                    &mut yielded,
                    cx,
                ) {
                    Poll::Ready(Ok(())) => true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => false,
                }
            };
            let down_ready = if down.done {
                true
            } else {
                match down.poll_transfer(
                    &mut b,
                    &mut a,
                    &mut down_write_timer,
                    idle_timeout,
                    &mut made_progress,
                    &mut yielded,
                    cx,
                ) {
                    Poll::Ready(Ok(())) => true,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => false,
                }
            };

            if up_ready && down_ready {
                return Poll::Ready(Ok((up.total, down.total)));
            }

            if made_progress {
                last_activity = TokioInstant::now();
            }

            if yielded {
                return Poll::Pending;
            }

            // Connection-level lazy reset-on-expiry idle detection.
            let deadline = last_activity + idle_timeout;
            if idle_timer.is_none() {
                idle_timer.as_mut().set(Some(sleep_until(deadline)));
            }
            while let Some(sleep) = idle_timer.as_mut().as_pin_mut() {
                if sleep.poll(cx).is_pending() {
                    break;
                }
                let now = TokioInstant::now();
                let current_deadline = last_activity + idle_timeout;
                if now >= current_deadline {
                    return Poll::Ready(Err(NebulaError::Timeout(
                        "connection idle timeout".into(),
                    )));
                }
                if let Some(sleep) = idle_timer.as_mut().as_pin_mut() {
                    sleep.reset(current_deadline);
                }
            }
            Poll::Pending
        })
        .await
    };

    tokio::select! {
        biased;
        _ = cancel_fut => Err(NebulaError::Closed("connection cancelled".into())),
        result = relay_fut => result,
    }
}

/// Monomorphized native `tokio::net::TcpStream` bidirectional relay fast path.
///
/// Identical timeout, write-block protection, half-close, cancellation, and sharded
/// traffic-accounting semantics as [`copy_bidirectional_refs`], with zero vtable dispatch.
pub async fn copy_bidirectional_tcp<C>(
    client: tokio::net::TcpStream,
    upstream: tokio::net::TcpStream,
    idle_timeout: Duration,
    upload_counter: &AtomicU64,
    download_counter: &AtomicU64,
    global_stats: Option<&TrafficStats>,
    cancel_fut: C,
) -> Result<(u64, u64)>
where
    C: Future<Output = ()>,
{
    copy_bidirectional_refs(
        client,
        upstream,
        idle_timeout,
        upload_counter,
        download_counter,
        global_stats,
        cancel_fut,
    )
    .await
}

const RELAY_SCRATCH_SIZE: usize = 64 * 1024;
const GLOBAL_FLUSH_THRESHOLD: u64 = 256 * 1024;
const MAX_PUMP_ITERS: usize = 16;

thread_local! {
    // One tail buffer per worker. Never keep connection-local spare capacity
    // across idle periods and never borrow thread-local storage across I/O.
    static SPARE_TAIL: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

// Move large blocked writes into the connection without a second allocation
// or memcpy. Small tails must not pin an entire 64 KiB scratch buffer.
enum PendingWrite {
    Tail(Vec<u8>),
    Full(ScratchGuard),
}

impl PendingWrite {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Tail(bytes) => bytes,
            Self::Full(scratch) => scratch,
        }
    }
}

struct DirectionState<'a> {
    pending: Option<PendingWrite>,
    pos: usize,
    cap: usize,
    total: u64,
    pending_global: u64,
    done: bool,
    shutting_down: bool,
    need_flush: bool,
    write_blocked_since: Option<TokioInstant>,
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
            pending: None,
            pos: 0,
            cap: 0,
            total: 0,
            pending_global: 0,
            done: false,
            shutting_down: false,
            need_flush: false,
            write_blocked_since: None,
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

    #[inline]
    fn account_write(&mut self, written: usize) {
        self.write_blocked_since = None;
        self.need_flush = true;
        let delta = written as u64;
        self.total += delta;
        self.counter.fetch_add(delta, Ordering::Relaxed);
        self.pending_global += delta;
        if self.pending_global >= GLOBAL_FLUSH_THRESHOLD {
            self.flush_global();
        }
    }

    fn keep_unwritten(&mut self, scratch: ScratchGuard, written: usize, end: usize) {
        let remaining = end - written;
        if remaining >= RELAY_SCRATCH_SIZE / 2 {
            self.pending = Some(PendingWrite::Full(scratch));
            self.pos = written;
            self.cap = end;
        } else {
            let mut tail = SPARE_TAIL
                .try_with(std::cell::Cell::take)
                .unwrap_or_default();
            if tail.capacity() < remaining {
                tail = Vec::with_capacity(remaining.next_power_of_two());
            }
            tail.extend_from_slice(&scratch[written..end]);
            self.pending = Some(PendingWrite::Tail(tail));
            self.pos = 0;
            self.cap = remaining;
        }
    }

    fn poll_write_block_timeout(
        &mut self,
        write_timer: &mut Pin<&mut Option<Sleep>>,
        idle: Duration,
        cx: &mut Context<'_>,
    ) -> Option<NebulaError> {
        let now = TokioInstant::now();
        let since = *self.write_blocked_since.get_or_insert(now);
        let deadline = since + idle;
        if now >= deadline {
            return Some(NebulaError::Timeout(format!(
                "{} write timeout",
                self.direction
            )));
        }
        if write_timer.is_none() {
            write_timer.as_mut().set(Some(sleep_until(deadline)));
        }
        loop {
            let sleep = write_timer.as_mut().as_pin_mut()?;
            if sleep.poll(cx).is_pending() {
                return None;
            }
            let now = TokioInstant::now();
            if now >= deadline {
                return Some(NebulaError::Timeout(format!(
                    "{} write timeout",
                    self.direction
                )));
            }
            if let Some(sleep) = write_timer.as_mut().as_pin_mut() {
                sleep.reset(deadline);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_transfer<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        write_timer: &mut Pin<&mut Option<Sleep>>,
        idle: Duration,
        made_progress: &mut bool,
        yielded: &mut bool,
        cx: &mut Context<'_>,
    ) -> Poll<Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // Reuse one checkout for the whole pump, including partial write retries.
        let mut scratch = None;
        for _ in 0..MAX_PUMP_ITERS {
            if let Some(pending) = &self.pending {
                match Pin::new(&mut *writer).poll_write(cx, &pending.bytes()[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        self.flush_global();
                        return Poll::Ready(Err(NebulaError::Io(io::Error::from(
                            io::ErrorKind::WriteZero,
                        ))));
                    }
                    Poll::Ready(Ok(w)) => {
                        *made_progress = true;
                        self.account_write(w);
                        self.pos += w;
                        if self.pos == self.cap {
                            match self.pending.take() {
                                Some(PendingWrite::Full(buf)) => scratch = Some(buf),
                                Some(PendingWrite::Tail(mut tail)) => {
                                    tail.clear();
                                    let _ = SPARE_TAIL.try_with(|spare| spare.set(tail));
                                }
                                None => unreachable!(),
                            }
                            self.pos = 0;
                            self.cap = 0;
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        self.flush_global();
                        return Poll::Ready(Err(NebulaError::Io(e)));
                    }
                    Poll::Pending => {
                        self.flush_global();
                        if let Some(err) = self.poll_write_block_timeout(write_timer, idle, cx) {
                            return Poll::Ready(Err(err));
                        }
                        return Poll::Pending;
                    }
                }
            }

            if self.shutting_down {
                if self.need_flush {
                    match Pin::new(&mut *writer).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            self.need_flush = false;
                            self.write_blocked_since = None;
                            *made_progress = true;
                        }
                        Poll::Ready(Err(e)) => {
                            self.flush_global();
                            return Poll::Ready(Err(NebulaError::Io(e)));
                        }
                        Poll::Pending => {
                            self.flush_global();
                            if let Some(err) = self.poll_write_block_timeout(write_timer, idle, cx) {
                                return Poll::Ready(Err(err));
                            }
                            return Poll::Pending;
                        }
                    }
                }
                return match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) | Poll::Ready(Err(_)) => {
                        self.write_blocked_since = None;
                        *made_progress = true;
                        self.flush_global();
                        self.done = true;
                        Poll::Ready(Ok(()))
                    }
                    Poll::Pending => {
                        self.flush_global();
                        if let Some(err) = self.poll_write_block_timeout(write_timer, idle, cx) {
                            return Poll::Ready(Err(err));
                        }
                        Poll::Pending
                    }
                };
            }

            let buf = scratch.get_or_insert_with(|| checkout_scratch(RELAY_SCRATCH_SIZE));
            let mut read_buf = ReadBuf::new(buf);
            match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                Poll::Pending => {
                    if self.need_flush {
                        match Pin::new(&mut *writer).poll_flush(cx) {
                            Poll::Ready(Ok(())) => {
                                self.need_flush = false;
                                self.write_blocked_since = None;
                                *made_progress = true;
                            }
                            Poll::Ready(Err(e)) => {
                                self.flush_global();
                                return Poll::Ready(Err(NebulaError::Io(e)));
                            }
                            Poll::Pending => {
                                self.flush_global();
                                if let Some(err) =
                                    self.poll_write_block_timeout(write_timer, idle, cx)
                                {
                                    return Poll::Ready(Err(err));
                                }
                                return Poll::Pending;
                            }
                        }
                    }
                    self.flush_global();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) => {}
            }
            *made_progress = true;
            let filled = read_buf.filled();
            let n = filled.len();
            if n == 0 {
                self.shutting_down = true;
                continue;
            }
            match Pin::new(&mut *writer).poll_write(cx, filled) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                }
                Poll::Ready(Ok(w)) => {
                    self.account_write(w);
                    if w < n {
                        self.keep_unwritten(scratch.take().unwrap(), w, n);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => {
                    self.keep_unwritten(scratch.take().unwrap(), 0, n);
                    self.flush_global();
                    if let Some(err) = self.poll_write_block_timeout(write_timer, idle, cx) {
                        return Poll::Ready(Err(err));
                    }
                    return Poll::Pending;
                }
            }
        }
        self.flush_global();
        *yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Drop for DirectionState<'_> {
    fn drop(&mut self) {
        self.flush_global();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn stalled_relay_preserves_partial_writes_and_releases_pending_storage() {
        for first_write in [1024, RELAY_SCRATCH_SIZE - 7] {
            let (mut src, mut reader) = duplex(RELAY_SCRATCH_SIZE);
            let (mut writer, mut dst) = duplex(first_write);
            let data: Vec<u8> = (0..RELAY_SCRATCH_SIZE).map(|i| (i % 251) as u8).collect();
            src.write_all(&data).await.unwrap();
            let counter = AtomicU64::new(0);
            let mut state = DirectionState::new(&counter, None, true, "test");
            let mut timer = std::pin::pin!(None::<Sleep>);
            let mut got = vec![0; data.len()];
            for offset in (0..data.len()).step_by(first_write) {
                // Tokio may cooperatively yield even on a writable duplex.
                // Poll with a real waker and wait for the next successful write.
                let step = std::future::poll_fn(|cx| {
                    let mut progress = false;
                    let mut yielded = false;
                    let result = state.poll_transfer(
                        &mut reader,
                        &mut writer,
                        &mut timer,
                        Duration::from_secs(10),
                        &mut progress,
                        &mut yielded,
                        cx,
                    );
                    assert!(result.is_pending());
                    if state.total > offset as u64 {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                });
                tokio::time::timeout(Duration::from_secs(2), step)
                    .await
                    .unwrap();
                if offset == 0 {
                    assert_eq!(
                        matches!(state.pending, Some(PendingWrite::Full(_))),
                        first_write == 1024
                    );
                }
                let end = (offset + first_write).min(data.len());
                dst.read_exact(&mut got[offset..end]).await.unwrap();
            }
            assert_eq!(got, data);
            assert!(state.pending.is_none());
            assert_eq!(counter.load(Ordering::Relaxed), data.len() as u64);
        }
    }

    struct BufferingWriter<W> {
        inner: W,
        buf: Vec<u8>,
        flushed: bool,
    }

    impl<W: AsyncRead + Unpin> AsyncRead for BufferingWriter<W> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, out)
        }
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for BufferingWriter<W> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.buf.extend_from_slice(data);
            self.flushed = false;
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            while !this.buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.buf) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "zero write on flush",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        this.buf.drain(..n);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            this.flushed = true;
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.as_mut().poll_flush(cx) {
                Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
                other => other,
            }
        }
    }

    #[tokio::test]
    async fn buffering_writer_flushed_by_bidirectional_relay() {
        let (mut cli_peer, cli_relay) = duplex(1024);
        let (up_inner, mut up_peer) = duplex(1024);
        let up_relay = BufferingWriter {
            inner: up_inner,
            buf: Vec::new(),
            flushed: true,
        };
        let up_bytes = AtomicU64::new(0);
        let down_bytes = AtomicU64::new(0);
        let relay = tokio::spawn(async move {
            copy_bidirectional_refs(
                cli_relay,
                up_relay,
                Duration::from_secs(5),
                &up_bytes,
                &down_bytes,
                None,
                std::future::pending::<()>(),
            )
            .await
        });

        cli_peer.write_all(b"ping-needs-flush").await.unwrap();
        let mut got = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(2), up_peer.read_exact(&mut got))
            .await
            .expect("relay must flush buffered writer before idling")
            .unwrap();
        assert_eq!(&got, b"ping-needs-flush");

        drop(cli_peer);
        drop(up_peer);
        let _ = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
    }
}
