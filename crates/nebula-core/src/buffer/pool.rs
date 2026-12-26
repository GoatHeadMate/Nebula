//! Sharded reusable UDP receive buffer pool and tiered general-purpose buffer pool.

use std::cell::Cell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use super::metrics::BufferPoolMetrics;

/// Standard maximum UDP payload buffer size.
pub const UDP_MAX_PACKET_SIZE: usize = 65535;
const DEFAULT_POOL_CAPACITY: usize = 64;
const POOL_SHARDS: usize = 16;

static NEXT_SHARD_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_SHARD_ID: Cell<usize> = Cell::new(NEXT_SHARD_ID.fetch_add(1, Ordering::Relaxed));
}

#[inline]
fn current_shard(shard_count: usize) -> usize {
    THREAD_SHARD_ID
        .try_with(|id| id.get())
        .unwrap_or_else(|_| NEXT_SHARD_ID.fetch_add(1, Ordering::Relaxed))
        % shard_count
}

#[repr(align(64))]
struct CachePaddedShard {
    buffers: Mutex<Vec<Vec<u8>>>,
    cached: AtomicUsize,
    allocations: std::sync::atomic::AtomicU64,
    reuses: std::sync::atomic::AtomicU64,
    in_use: AtomicUsize,
    peak_in_use: AtomicUsize,
}

impl CachePaddedShard {
    fn new(cap: usize) -> Self {
        Self {
            buffers: Mutex::new(Vec::with_capacity(cap)),
            cached: AtomicUsize::new(0),
            allocations: std::sync::atomic::AtomicU64::new(0),
            reuses: std::sync::atomic::AtomicU64::new(0),
            in_use: AtomicUsize::new(0),
            peak_in_use: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn record_checkout(&self, reused: bool) {
        if reused {
            self.reuses.fetch_add(1, Ordering::Relaxed);
        } else {
            self.allocations.fetch_add(1, Ordering::Relaxed);
        }
        let cur = self.in_use.fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak_in_use.load(Ordering::Relaxed);
        while cur > peak {
            match self.peak_in_use.compare_exchange_weak(
                peak,
                cur,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }

    #[inline]
    fn record_return(&self) {
        self.in_use.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Sharded bounded pool of reusable 64 KiB UDP receive buffers avoiding per-packet
/// allocations and global mutex contention.
pub struct UdpBufPool {
    max_cached: usize,
    per_shard_cap: usize,
    shards: Box<[CachePaddedShard]>,
}

impl UdpBufPool {
    /// Creates a new sharded pool retaining up to `max_cached` idle buffers total.
    pub fn new(max_cached: usize) -> Self {
        let shard_count = if max_cached <= 1 { 1 } else { POOL_SHARDS };
        let per_shard_cap = if max_cached == 0 {
            0
        } else {
            (max_cached / shard_count).max(1)
        };
        let per_shard_hint = per_shard_cap.clamp(1, 8);
        let shards = (0..shard_count)
            .map(|_| CachePaddedShard::new(per_shard_hint))
            .collect();
        Self {
            max_cached,
            per_shard_cap,
            shards,
        }
    }

    /// Returns the process-wide shared UDP receive buffer pool.
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<UdpBufPool> = OnceLock::new();
        GLOBAL.get_or_init(|| Self::new(DEFAULT_POOL_CAPACITY))
    }

    /// Checks out a 64 KiB receive buffer, automatically returning it on drop.
    pub fn checkout(&self) -> PooledUdpBuf<'_> {
        let idx = current_shard(self.shards.len());
        let mut buf = self.pop_from_shard(idx).or_else(|| {
            if self.max_cached == 0 {
                return None;
            }
            for offset in 1..self.shards.len() {
                let sidx = (idx + offset) % self.shards.len();
                if self.shards[sidx].cached.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                if let Some(b) = self.pop_from_shard(sidx) {
                    return Some(b);
                }
            }
            None
        });

        let reused = buf.is_some();
        let mut out = buf.take().unwrap_or_else(|| vec![0u8; UDP_MAX_PACKET_SIZE]);
        if out.len() != UDP_MAX_PACKET_SIZE {
            out.resize(UDP_MAX_PACKET_SIZE, 0);
        }
        self.shards[idx].record_checkout(reused);
        PooledUdpBuf {
            pool: self,
            shard_idx: idx,
            buf: Some(out),
        }
    }

    #[inline]
    fn pop_from_shard(&self, idx: usize) -> Option<Vec<u8>> {
        let popped = self.shards[idx]
            .buffers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop();
        if popped.is_some() {
            self.shards[idx].cached.fetch_sub(1, Ordering::Relaxed);
        }
        popped
    }

    /// Returns total fresh buffer allocations performed by this pool.
    #[inline]
    pub fn allocations(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.allocations.load(Ordering::Relaxed))
            .sum()
    }

    /// Returns total buffer reuses served from this pool.
    #[inline]
    pub fn reuses(&self) -> u64 {
        self.shards
            .iter()
            .map(|s| s.reuses.load(Ordering::Relaxed))
            .sum()
    }

    /// Returns total bytes currently checked out from this pool.
    #[inline]
    pub fn in_use_bytes(&self) -> usize {
        self.in_use_buffers() * UDP_MAX_PACKET_SIZE
    }

    /// Returns peak bytes checked out simultaneously from this pool.
    #[inline]
    pub fn peak_in_use_bytes(&self) -> usize {
        self.peak_in_use_buffers() * UDP_MAX_PACKET_SIZE
    }

    /// Returns total buffers currently checked out from this pool.
    #[inline]
    pub fn in_use_buffers(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.in_use.load(Ordering::Relaxed))
            .sum()
    }

    /// Returns peak buffers checked out simultaneously from this pool.
    #[inline]
    pub fn peak_in_use_buffers(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.peak_in_use.load(Ordering::Relaxed))
            .sum()
    }

    /// Returns the number of idle buffers currently cached in the pool.
    pub fn cached_len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.cached.load(Ordering::Relaxed))
            .sum()
    }

    fn return_buf(&self, shard_idx: usize, buf: Vec<u8>) {
        let shard = &self.shards[shard_idx];
        shard.record_return();
        if self.per_shard_cap == 0
            || buf.capacity() < UDP_MAX_PACKET_SIZE
            || buf.capacity() > UDP_MAX_PACKET_SIZE * 2
        {
            return;
        }
        let mut guard = shard.buffers.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < self.per_shard_cap {
            guard.push(buf);
            shard.cached.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// RAII handle wrapping a pooled UDP buffer; returns the buffer to [`UdpBufPool`] on drop.
pub struct PooledUdpBuf<'a> {
    pool: &'a UdpBufPool,
    shard_idx: usize,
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
            self.pool.return_buf(self.shard_idx, buf);
        }
    }
}

const TIER_SMALL: usize = 4 * 1024;
const TIER_MED: usize = 16 * 1024;
const TIER_LARGE: usize = 64 * 1024;

/// General-purpose tiered buffer pool covering 4 KiB, 16 KiB, and 64 KiB classes.
pub struct TieredBufPool {
    max_per_tier: usize,
    small: Mutex<Vec<Vec<u8>>>,
    medium: Mutex<Vec<Vec<u8>>>,
    large: Mutex<Vec<Vec<u8>>>,
    metrics: BufferPoolMetrics,
}

impl TieredBufPool {
    /// Creates a new tiered pool retaining up to `max_per_tier` idle buffers per size class.
    pub fn new(max_per_tier: usize) -> Self {
        Self {
            max_per_tier,
            small: Mutex::new(Vec::new()),
            medium: Mutex::new(Vec::new()),
            large: Mutex::new(Vec::new()),
            metrics: BufferPoolMetrics::new(),
        }
    }

    /// Checks out a buffer of at least `size` bytes.
    pub fn checkout(&self, size: usize) -> TieredBufGuard<'_> {
        let (tier_size, bucket) = if size <= TIER_SMALL {
            (TIER_SMALL, Some(&self.small))
        } else if size <= TIER_MED {
            (TIER_MED, Some(&self.medium))
        } else if size <= TIER_LARGE {
            (TIER_LARGE, Some(&self.large))
        } else {
            (size, None)
        };
        let popped = bucket.and_then(|b| b.lock().unwrap_or_else(|e| e.into_inner()).pop());
        let reused = popped.is_some();
        let mut buf = popped.unwrap_or_else(|| vec![0u8; tier_size]);
        if buf.len() < size {
            buf.resize(size, 0);
        }
        let tracked_bytes = buf.capacity().max(size);
        self.metrics.record_checkout(tracked_bytes, reused);
        TieredBufGuard {
            pool: self,
            tracked_bytes,
            len: size,
            buf: Some(buf),
        }
    }

    /// Returns a reference to the underlying [`BufferPoolMetrics`].
    #[inline]
    pub fn metrics(&self) -> &BufferPoolMetrics {
        &self.metrics
    }

    fn return_buf(&self, tracked_bytes: usize, buf: Vec<u8>) {
        self.metrics.record_return(tracked_bytes);
        let cap = buf.capacity();
        let bucket = if cap == TIER_SMALL {
            &self.small
        } else if cap == TIER_MED {
            &self.medium
        } else if cap == TIER_LARGE {
            &self.large
        } else {
            return;
        };
        let mut guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < self.max_per_tier {
            guard.push(buf);
        }
    }
}

/// RAII handle wrapping a buffer checked out from [`TieredBufPool`].
pub struct TieredBufGuard<'a> {
    pool: &'a TieredBufPool,
    tracked_bytes: usize,
    len: usize,
    buf: Option<Vec<u8>>,
}

impl Deref for TieredBufGuard<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.buf.as_deref().expect("tiered buffer present")[..self.len]
    }
}

impl DerefMut for TieredBufGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        let len = self.len;
        &mut self.buf.as_deref_mut().expect("tiered buffer present")[..len]
    }
}

impl Drop for TieredBufGuard<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.return_buf(self.tracked_bytes, buf);
        }
    }
}
