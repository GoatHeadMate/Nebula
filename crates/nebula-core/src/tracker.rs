//! Global traffic counters and live connection tracking.

use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, broadcast};

use crate::metadata::{ConnId, SessionMetadata};

#[derive(Default)]
struct ConnIdHasher(u64);

impl Hasher for ConnIdHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x517c_c1b7_2722_0a95) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }
}

const TRAFFIC_SHARDS: usize = 16;

#[repr(align(64))]
#[derive(Debug, Default)]
struct CachePadded<T>(T);

fn current_shard() -> usize {
    thread_local! {
        static THREAD_SHARD: usize = {
            static NEXT_SHARD: AtomicU64 = AtomicU64::new(0);
            NEXT_SHARD.fetch_add(1, Ordering::Relaxed) as usize & (TRAFFIC_SHARDS - 1)
        };
    }
    THREAD_SHARD.with(|s| *s)
}

/// Cache-line-padded, sharded atomic counters tracking aggregate kernel traffic and connections.
#[derive(Debug, Default)]
pub struct TrafficStats {
    upload_shards: [CachePadded<AtomicU64>; TRAFFIC_SHARDS],
    download_shards: [CachePadded<AtomicU64>; TRAFFIC_SHARDS],
    active_connections: CachePadded<AtomicU64>,
    total_connections: CachePadded<AtomicU64>,
}

impl TrafficStats {
    /// Creates a zero-initialized stats instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records uploaded bytes on the calling thread's shard.
    #[inline]
    pub fn add_upload(&self, bytes: u64) {
        self.add_upload_sharded(current_shard(), bytes);
    }

    /// Records downloaded bytes on the calling thread's shard.
    #[inline]
    pub fn add_download(&self, bytes: u64) {
        self.add_download_sharded(current_shard(), bytes);
    }

    /// Records uploaded bytes on an explicit shard index.
    #[inline]
    pub fn add_upload_sharded(&self, shard: usize, bytes: u64) {
        self.upload_shards[shard & (TRAFFIC_SHARDS - 1)]
            .0
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records downloaded bytes on an explicit shard index.
    #[inline]
    pub fn add_download_sharded(&self, shard: usize, bytes: u64) {
        self.download_shards[shard & (TRAFFIC_SHARDS - 1)]
            .0
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// Returns the active connection count directly without summing traffic shards.
    #[inline]
    pub fn active_connections(&self) -> u64 {
        self.active_connections.0.load(Ordering::Relaxed)
    }

    /// Takes a consistent snapshot of all counters summed across shards.
    pub fn snapshot(&self) -> TrafficSnapshot {
        let upload_total = self
            .upload_shards
            .iter()
            .map(|s| s.0.load(Ordering::Relaxed))
            .sum();
        let download_total = self
            .download_shards
            .iter()
            .map(|s| s.0.load(Ordering::Relaxed))
            .sum();
        TrafficSnapshot {
            upload_total,
            download_total,
            active_connections: self.active_connections.0.load(Ordering::Relaxed),
            total_connections: self.total_connections.0.load(Ordering::Relaxed),
        }
    }
}

/// Serializable point-in-time snapshot of [`TrafficStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    /// Total uploaded bytes.
    pub upload_total: u64,
    /// Total downloaded bytes.
    pub download_total: u64,
    /// Active connection count.
    pub active_connections: u64,
    /// Total historical connections opened.
    pub total_connections: u64,
}

/// Runtime record representing one tracked active connection.
#[derive(Debug)]
pub struct TrackedConnection {
    /// Connection ID.
    pub id: ConnId,
    /// Session metadata snapshot.
    pub metadata: SessionMetadata,
    /// Per-connection uploaded bytes (inlined to save a heap allocation per connection).
    pub upload_bytes: AtomicU64,
    /// Per-connection downloaded bytes (inlined to save a heap allocation per connection).
    pub download_bytes: AtomicU64,
    /// Inline zero-alloc cancellation flag.
    cancelled: AtomicBool,
    /// Inline wakeup notification triggered on cancellation.
    cancel_notify: Notify,
}

impl TrackedConnection {
    /// Signals cancellation for this connection without heap allocations.
    #[inline]
    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.cancel_notify.notify_waiters();
        }
    }

    /// Returns `true` if cancellation has been requested for this connection.
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Completes once cancellation has been requested for this connection.
    pub async fn wait_cancelled(&self) {
        loop {
            let notified = self.cancel_notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }

    /// Returns a serializable snapshot of this connection's current state.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        ConnectionSnapshot {
            id: self.id,
            metadata: self.metadata.clone(),
            upload_bytes: self.upload_bytes.load(Ordering::Relaxed),
            download_bytes: self.download_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Serializable snapshot of a tracked connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    /// Connection ID.
    pub id: ConnId,
    /// Session metadata.
    pub metadata: SessionMetadata,
    /// Uploaded bytes observed so far.
    pub upload_bytes: u64,
    /// Downloaded bytes observed so far.
    pub download_bytes: u64,
}

/// Lifecycle event emitted by [`ConnTracker`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ConnEvent {
    /// A new connection was registered.
    Opened(Box<ConnectionSnapshot>),
    /// A tracked connection closed and was removed.
    Closed {
        /// Closed connection ID.
        id: ConnId,
        /// Final uploaded byte count.
        upload_bytes: u64,
        /// Final downloaded byte count.
        download_bytes: u64,
    },
}

/// Concurrent registry of active connections with broadcast lifecycle events.
pub struct ConnTracker {
    connections: DashMap<ConnId, Arc<TrackedConnection>, BuildHasherDefault<ConnIdHasher>>,
    stats: Arc<TrafficStats>,
    events: broadcast::Sender<ConnEvent>,
}

impl ConnTracker {
    /// Creates a new tracker with the given event broadcast capacity.
    pub fn new(event_capacity: usize) -> Self {
        let (events, _) = broadcast::channel(event_capacity.max(16));
        Self {
            connections: DashMap::with_hasher(BuildHasherDefault::default()),
            stats: Arc::new(TrafficStats::new()),
            events,
        }
    }

    /// Registers a new active connection and emits [`ConnEvent::Opened`].
    pub fn register(&self, metadata: SessionMetadata) -> Arc<TrackedConnection> {
        let id = metadata.id;
        let conn = Arc::new(TrackedConnection {
            id,
            metadata,
            upload_bytes: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            cancel_notify: Notify::new(),
        });
        self.connections.insert(id, Arc::clone(&conn));
        self.stats
            .active_connections
            .0
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .total_connections
            .0
            .fetch_add(1, Ordering::Relaxed);
        if self.events.receiver_count() != 0 {
            let _ = self
                .events
                .send(ConnEvent::Opened(Box::new(conn.snapshot())));
        }
        conn
    }

    /// Removes a connection and emits [`ConnEvent::Closed`], if present.
    pub fn unregister(&self, id: ConnId) -> Option<ConnectionSnapshot> {
        self.remove(id).map(|conn| conn.snapshot())
    }

    /// Remove a session without copying metadata when the caller needs no snapshot.
    fn remove(&self, id: ConnId) -> Option<Arc<TrackedConnection>> {
        let (_, conn) = self.connections.remove(&id)?;
        self.stats
            .active_connections
            .0
            .fetch_sub(1, Ordering::Relaxed);
        if self.events.receiver_count() != 0 {
            let _ = self.events.send(ConnEvent::Closed {
                id,
                upload_bytes: conn.upload_bytes.load(Ordering::Relaxed),
                download_bytes: conn.download_bytes.load(Ordering::Relaxed),
            });
        }
        Some(conn)
    }

    /// Register until the task completes, returns an error or is aborted.
    pub fn track(&self, metadata: SessionMetadata) -> SessionGuard<'_> {
        SessionGuard {
            tracker: self,
            conn: self.register(metadata),
        }
    }

    /// Returns a snapshot of every currently active connection.
    pub fn snapshot_all(&self) -> Vec<ConnectionSnapshot> {
        self.connections
            .iter()
            .map(|entry| entry.value().snapshot())
            .collect()
    }

    /// Signals cancellation for a single connection. Returns `true` if found.
    pub fn close(&self, id: ConnId) -> bool {
        if let Some(entry) = self.connections.get(&id) {
            entry.cancel();
            true
        } else {
            false
        }
    }

    /// Signals cancellation for all active connections and returns how many were signaled.
    pub fn close_all(&self) -> usize {
        let mut count = 0;
        for entry in self.connections.iter() {
            entry.cancel();
            count += 1;
        }
        count
    }

    /// Subscribes to connection open/close events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<ConnEvent> {
        self.events.subscribe()
    }

    /// Returns a shared handle to aggregate traffic statistics.
    pub fn stats(&self) -> Arc<TrafficStats> {
        Arc::clone(&self.stats)
    }

    /// Returns a borrowed reference to aggregate traffic statistics without cloning an `Arc`.
    pub fn stats_ref(&self) -> &TrafficStats {
        &self.stats
    }

    /// Returns the number of currently tracked connections.
    pub fn active_count(&self) -> usize {
        self.connections.len()
    }
}

impl Default for ConnTracker {
    fn default() -> Self {
        Self::new(256)
    }
}

/// Owns a session registration for the lifetime of a relay future.
pub struct SessionGuard<'a> {
    tracker: &'a ConnTracker,
    conn: Arc<TrackedConnection>,
}

impl std::ops::Deref for SessionGuard<'_> {
    type Target = TrackedConnection;

    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.tracker.remove(self.conn.id);
    }
}
