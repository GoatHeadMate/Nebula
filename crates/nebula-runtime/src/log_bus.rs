//! Broadcast log bus and ring buffer powering `/v1/ws/logs`.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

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
    /// Non-zero when at least one subscriber may exist; skips locking the broadcast channel when idle.
    sub_epoch: AtomicU64,
}

impl LogBus {
    /// Creates a new log bus with the given ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        Self::new_with_enabled(capacity, true)
    }

    /// Creates a new log bus optionally disabling ring-buffer recording when no API is exposed.
    pub fn new_with_enabled(capacity: usize, record_ring: bool) -> Self {
        let cap = capacity.clamp(16, 16_384);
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
            sub_epoch: AtomicU64::new(0),
        }
    }

    /// Returns `true` when either ring-buffer recording is enabled or at least one live subscriber is attached.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.record_ring || self.has_subscribers()
    }

    #[inline]
    fn has_subscribers(&self) -> bool {
        let epoch = self.sub_epoch.load(Ordering::Acquire);
        if epoch == 0 {
            return false;
        }
        if self.tx.receiver_count() == 0 {
            let _ = self
                .sub_epoch
                .compare_exchange(epoch, 0, Ordering::AcqRel, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// Publishes a structured log entry.
    pub fn publish(
        &self,
        level: impl Into<Cow<'static, str>>,
        target: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
    ) {
        if !self.is_active() {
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
        if !self.is_active() {
            return;
        }
        self.publish_inner(Cow::Borrowed(level), Cow::Borrowed(target), message());
    }

    fn publish_inner(
        &self,
        level: Cow<'static, str>,
        target: Cow<'static, str>,
        message: String,
    ) {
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
        if !self.has_subscribers() {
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
        let rx = self.tx.subscribe();
        let mut cur = self.sub_epoch.load(Ordering::Acquire);
        loop {
            let next = cur.wrapping_add(1).max(1);
            match self.sub_epoch.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        rx
    }
}
