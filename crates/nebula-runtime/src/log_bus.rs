//! Broadcast log bus and ring buffer powering `/v1/ws/logs`.

use std::collections::VecDeque;

use chrono::Utc;
use nebula_api::LogEntry;
use parking_lot::Mutex;
use tokio::sync::broadcast;

/// In-memory ring buffer + broadcast channel for kernel log entries.
pub struct LogBus {
    capacity: usize,
    record_ring: bool,
    ring: Mutex<VecDeque<LogEntry>>,
    tx: broadcast::Sender<LogEntry>,
}

impl LogBus {
    /// Creates a new log bus with the given ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        Self::new_with_enabled(capacity, true)
    }

    /// Creates a new log bus optionally disabling ring-buffer recording when no API is exposed.
    pub fn new_with_enabled(capacity: usize, record_ring: bool) -> Self {
        let cap = capacity.max(16);
        let (tx, _) = broadcast::channel(cap);
        Self {
            capacity: cap,
            record_ring,
            ring: Mutex::new(if record_ring {
                VecDeque::with_capacity(cap)
            } else {
                VecDeque::new()
            }),
            tx,
        }
    }

    /// Publishes a structured log entry.
    pub fn publish(
        &self,
        level: impl Into<String>,
        target: impl Into<String>,
        message: impl Into<String>,
    ) {
        if !self.record_ring && self.tx.receiver_count() == 0 {
            return;
        }
        self.publish_inner(level.into(), target.into(), message.into());
    }

    /// Publishes a structured log entry lazily, skipping formatting, clock lookup,
    /// and mutex locking when ring recording is disabled and no subscribers exist.
    pub fn publish_lazy(
        &self,
        level: &'static str,
        target: &'static str,
        message: impl FnOnce() -> String,
    ) {
        if !self.record_ring && self.tx.receiver_count() == 0 {
            return;
        }
        self.publish_inner(level.to_owned(), target.to_owned(), message());
    }

    fn publish_inner(&self, level: String, target: String, message: String) {
        let entry = LogEntry {
            timestamp: Utc::now(),
            level,
            target,
            message,
        };
        if !self.record_ring {
            let _ = self.tx.send(entry);
            return;
        }
        let mut ring = self.ring.lock();
        if ring.len() >= self.capacity {
            ring.pop_front();
        }
        if self.tx.receiver_count() == 0 {
            ring.push_back(entry);
            return;
        }
        ring.push_back(entry.clone());
        drop(ring);
        let _ = self.tx.send(entry);
    }

    /// Returns a snapshot of recent buffered log entries.
    pub fn recent(&self) -> Vec<LogEntry> {
        self.ring.lock().iter().cloned().collect()
    }

    /// Subscribes to live log entries.
    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}
