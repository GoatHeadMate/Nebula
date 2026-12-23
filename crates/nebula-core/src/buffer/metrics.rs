//! Atomic observability counters for buffer pools and UDP datagram handling.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Snapshot of [`BufferPoolMetrics`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BufferPoolSnapshot {
    /// Total fresh buffer allocations performed by the pool.
    pub allocations: u64,
    /// Total buffer checkouts satisfied from cached idle buffers.
    pub reuses: u64,
    /// Bytes currently checked out by active callers.
    pub in_use_bytes: usize,
    /// High-water mark of `in_use_bytes`.
    pub peak_in_use_bytes: usize,
    /// Number of buffers currently checked out by active callers.
    pub in_use_buffers: usize,
    /// High-water mark of `in_use_buffers`.
    pub peak_in_use_buffers: usize,
}

/// Lock-free atomic usage and reuse metrics for pooled buffers.
#[derive(Debug, Default)]
pub struct BufferPoolMetrics {
    allocations: AtomicU64,
    reuses: AtomicU64,
    in_use_bytes: AtomicUsize,
    peak_in_use_bytes: AtomicUsize,
    in_use_buffers: AtomicUsize,
    peak_in_use_buffers: AtomicUsize,
}

impl BufferPoolMetrics {
    /// Creates zero-initialized buffer pool metrics.
    pub const fn new() -> Self {
        Self {
            allocations: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
            in_use_bytes: AtomicUsize::new(0),
            peak_in_use_bytes: AtomicUsize::new(0),
            in_use_buffers: AtomicUsize::new(0),
            peak_in_use_buffers: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn record_checkout(&self, bytes: usize, reused: bool) {
        if reused {
            self.reuses.fetch_add(1, Ordering::Relaxed);
        } else {
            self.allocations.fetch_add(1, Ordering::Relaxed);
        }
        let now_bytes = self.in_use_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
        update_peak(&self.peak_in_use_bytes, now_bytes);
        let now_bufs = self.in_use_buffers.fetch_add(1, Ordering::AcqRel) + 1;
        update_peak(&self.peak_in_use_buffers, now_bufs);
    }

    #[inline]
    pub(crate) fn record_return(&self, bytes: usize) {
        self.in_use_bytes.fetch_sub(bytes, Ordering::AcqRel);
        self.in_use_buffers.fetch_sub(1, Ordering::AcqRel);
    }

    /// Returns total fresh buffer allocations performed by the pool.
    #[inline]
    pub fn allocations(&self) -> u64 {
        self.allocations.load(Ordering::Relaxed)
    }

    /// Returns total buffer reuses served from cached buffers.
    #[inline]
    pub fn reuses(&self) -> u64 {
        self.reuses.load(Ordering::Relaxed)
    }

    /// Returns total bytes currently checked out from the pool.
    #[inline]
    pub fn in_use_bytes(&self) -> usize {
        self.in_use_bytes.load(Ordering::Acquire)
    }

    /// Returns peak bytes checked out simultaneously from the pool.
    #[inline]
    pub fn peak_in_use_bytes(&self) -> usize {
        self.peak_in_use_bytes.load(Ordering::Relaxed)
    }

    /// Returns total buffers currently checked out from the pool.
    #[inline]
    pub fn in_use_buffers(&self) -> usize {
        self.in_use_buffers.load(Ordering::Acquire)
    }

    /// Returns peak buffers checked out simultaneously from the pool.
    #[inline]
    pub fn peak_in_use_buffers(&self) -> usize {
        self.peak_in_use_buffers.load(Ordering::Relaxed)
    }

    /// Returns a point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> BufferPoolSnapshot {
        BufferPoolSnapshot {
            allocations: self.allocations(),
            reuses: self.reuses(),
            in_use_bytes: self.in_use_bytes(),
            peak_in_use_bytes: self.peak_in_use_bytes(),
            in_use_buffers: self.in_use_buffers(),
            peak_in_use_buffers: self.peak_in_use_buffers(),
        }
    }
}

#[inline]
pub(crate) fn update_peak(peak: &AtomicUsize, candidate: usize) {
    let mut cur = peak.load(Ordering::Relaxed);
    while candidate > cur {
        match peak.compare_exchange_weak(cur, candidate, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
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
