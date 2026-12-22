//! Broadcast log bus and ring buffer powering `/v1/ws/logs`.

use std::collections::VecDeque;

use chrono::Utc;
use nebula_api::LogEntry;
use parking_lot::Mutex;
use tokio::sync::broadcast;

/// In-memory ring buffer + broadcast channel for kernel log entries.
pub struct LogBus {
    capacity: usize,
    ring: Mutex<VecDeque<LogEntry>>,
    tx: broadcast::Sender<LogEntry>,
}

impl LogBus {
    /// Creates a new log bus with the given ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        let (tx, _) = broadcast::channel(cap);
        Self {
            capacity: cap,
            ring: Mutex::new(VecDeque::with_capacity(cap)),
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
        let entry = LogEntry {
            timestamp: Utc::now(),
            level: level.into(),
            target: target.into(),
            message: message.into(),
        };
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
