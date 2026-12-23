//! Bounded reusable 64 KiB UDP receive buffer pool and lightweight UDP latency/loss metrics.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// Standard maximum UDP payload buffer size.
pub const UDP_MAX_PACKET_SIZE: usize = 65535;
const DEFAULT_POOL_CAPACITY: usize = 64;

/// Bounded pool of reusable 64 KiB UDP receive buffers avoiding per-packet heap allocations.
pub struct UdpBufPool {
    max_cached: usize,
    buffers: Mutex<Vec<Vec<u8>>>,
    allocations: AtomicU64,
    reuses: AtomicU64,
}

impl UdpBufPool {
    /// Creates a new pool retaining up to `max_cached` buffers.
    pub fn new(max_cached: usize) -> Self {
        Self {
            max_cached,
            buffers: Mutex::new(Vec::with_capacity(max_cached.min(64))),
            allocations: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
        }
    }

    /// Returns the process-wide shared UDP receive buffer pool.
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<UdpBufPool> = OnceLock::new();
        GLOBAL.get_or_init(|| Self::new(DEFAULT_POOL_CAPACITY))
    }

    /// Checks out a 64 KiB receive buffer, automatically returning it on drop.
    pub fn checkout(&self) -> PooledUdpBuf<'_> {
        let mut buf = if let Some(b) = self.buffers.lock().unwrap_or_else(|e| e.into_inner()).pop()
        {
            self.reuses.fetch_add(1, Ordering::Relaxed);
            b
        } else {
            self.allocations.fetch_add(1, Ordering::Relaxed);
            vec![0u8; UDP_MAX_PACKET_SIZE]
        };
        if buf.len() != UDP_MAX_PACKET_SIZE {
            buf.resize(UDP_MAX_PACKET_SIZE, 0);
        }
        PooledUdpBuf {
            pool: self,
            buf: Some(buf),
        }
    }

    /// Returns total fresh buffer allocations performed by this pool.
    pub fn allocations(&self) -> u64 {
        self.allocations.load(Ordering::Relaxed)
    }

    /// Returns total buffer reuses served from this pool.
    pub fn reuses(&self) -> u64 {
        self.reuses.load(Ordering::Relaxed)
    }

    /// Returns the number of idle buffers currently cached in the pool.
    pub fn cached_len(&self) -> usize {
        self.buffers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn return_buf(&self, buf: Vec<u8>) {
        let mut guard = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < self.max_cached && buf.capacity() >= UDP_MAX_PACKET_SIZE {
            guard.push(buf);
        }
    }
}

/// RAII handle wrapping a pooled UDP buffer; returns the buffer to [`UdpBufPool`] on drop.
pub struct PooledUdpBuf<'a> {
    pool: &'a UdpBufPool,
    buf: Option<Vec<u8>>,
}

impl Deref for PooledUdpBuf<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.buf.as_deref().expect("pooled buffer present")
    }
}

impl DerefMut for PooledUdpBuf<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buf.as_deref_mut().expect("pooled buffer present")
    }
}

impl Drop for PooledUdpBuf<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.return_buf(buf);
        }
    }
}

/// Lightweight atomic UDP datagram observability counters.
#[derive(Debug, Default)]
pub struct UdpMetrics {
    /// Total datagrams observed.
    pub packets: AtomicU64,
    /// Total datagrams dropped (e.g., full queue).
    pub dropped: AtomicU64,
    /// Last recorded one-way/RTT latency sample in microseconds.
    last_latency_us: AtomicU64,
    /// Minimum observed latency in microseconds.
    min_latency_us: AtomicU64,
    /// Maximum observed latency in microseconds.
    max_latency_us: AtomicU64,
    /// Exponentially smoothed inter-packet jitter in microseconds.
    jitter_us: AtomicU64,
}

impl UdpMetrics {
    /// Creates a zero-initialized metrics tracker.
    pub fn new() -> Self {
        Self {
            min_latency_us: AtomicU64::new(u64::MAX),
            ..Self::default()
        }
    }

    /// Records a single datagram latency sample in microseconds.
    pub fn record_latency_us(&self, sample_us: u64) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        let prev = self.last_latency_us.swap(sample_us, Ordering::Relaxed);
        self.min_latency_us.fetch_min(sample_us, Ordering::Relaxed);
        self.max_latency_us.fetch_max(sample_us, Ordering::Relaxed);
        if prev > 0 {
            let delta = sample_us.abs_diff(prev);
            let old_j = self.jitter_us.load(Ordering::Relaxed);
            // RFC 3550-style smoothed jitter: J += (|D| - J) / 16
            let next_j = if old_j == 0 {
                delta
            } else {
                old_j + delta / 16 - old_j / 16
            };
            self.jitter_us.store(next_j, Ordering::Relaxed);
        }
    }

    /// Records a dropped datagram.
    pub fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns `(packets, dropped, min_us, max_us, jitter_us)`.
    pub fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        let min_v = self.min_latency_us.load(Ordering::Relaxed);
        (
            self.packets.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
            if min_v == u64::MAX { 0 } else { min_v },
            self.max_latency_us.load(Ordering::Relaxed),
            self.jitter_us.load(Ordering::Relaxed),
        )
    }
}
