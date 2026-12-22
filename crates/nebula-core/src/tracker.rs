//! Global traffic counters and live connection tracking.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::metadata::{ConnId, SessionMetadata};

/// Atomic counters tracking aggregate kernel traffic and connection counts.
#[derive(Debug, Default)]
pub struct TrafficStats {
    /// Total uploaded bytes across all connections.
    pub upload_total: AtomicU64,
    /// Total downloaded bytes across all connections.
    pub download_total: AtomicU64,
    /// Current number of active connections.
    pub active_connections: AtomicU64,
    /// Cumulative count of connections opened since kernel start.
    pub total_connections: AtomicU64,
}

impl TrafficStats {
    /// Creates a zero-initialized stats instance.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records uploaded bytes.
    pub fn add_upload(&self, bytes: u64) {
        self.upload_total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records downloaded bytes.
    pub fn add_download(&self, bytes: u64) {
        self.download_total.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Takes a consistent snapshot of all counters.
    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            upload_total: self.upload_total.load(Ordering::Relaxed),
            download_total: self.download_total.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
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
    /// Per-connection uploaded bytes.
    pub upload_bytes: Arc<AtomicU64>,
    /// Per-connection downloaded bytes.
    pub download_bytes: Arc<AtomicU64>,
    /// Cancellation token used to forcibly terminate this connection.
    pub cancel: CancellationToken,
}

impl TrackedConnection {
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
    connections: DashMap<ConnId, Arc<TrackedConnection>>,
    stats: Arc<TrafficStats>,
    events: broadcast::Sender<ConnEvent>,
}

impl ConnTracker {
    /// Creates a new tracker with the given event broadcast capacity.
    pub fn new(event_capacity: usize) -> Self {
        let (events, _) = broadcast::channel(event_capacity.max(16));
        Self {
            connections: DashMap::new(),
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
            upload_bytes: Arc::new(AtomicU64::new(0)),
            download_bytes: Arc::new(AtomicU64::new(0)),
            cancel: CancellationToken::new(),
        });
        self.connections.insert(id, Arc::clone(&conn));
        self.stats
            .active_connections
            .fetch_add(1, Ordering::Relaxed);
        self.stats.total_connections.fetch_add(1, Ordering::Relaxed);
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
            .fetch_sub(1, Ordering::Relaxed);
        let _ = self.events.send(ConnEvent::Closed {
            id,
            upload_bytes: conn.upload_bytes.load(Ordering::Relaxed),
            download_bytes: conn.download_bytes.load(Ordering::Relaxed),
        });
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
            entry.cancel.cancel();
            true
        } else {
            false
        }
    }

    /// Signals cancellation for all active connections and returns how many were signaled.
    pub fn close_all(&self) -> usize {
        let mut count = 0;
        for entry in self.connections.iter() {
            entry.cancel.cancel();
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
