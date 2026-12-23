//! Strict hierarchical global + per-connection byte budgets with race-free mirroring.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::Notify;
use tokio::sync::futures::Notified;

use super::lease::ByteLease;
use super::metrics::update_peak;

/// Outcome of attempting to reserve bytes from a [`ScopedByteBudget`].
pub enum ReserveOutcome {
    /// Reserved `1..=want` bytes strictly within both per-connection and global limits.
    Reserved(ByteLease),
    /// Per-connection byte budget is currently full.
    ConnFull,
    /// Global byte budget is currently full.
    GlobalFull,
}

/// Observer notified strictly after internal budget reservation and before internal release.
///
/// This guarantees external counters observe `0 <= external_used <= internal_used <= limit`.
pub trait ByteBudgetObserver: Send + Sync {
    /// Called immediately after `bytes` are committed against both connection and global limits.
    fn on_reserve(&self, bytes: usize);
    /// Called immediately before `bytes` are returned to internal counters, followed by wakeup.
    fn on_release(&self, bytes: usize);
    /// Called after bytes are returned and internal counters are updated to wake paused consumers.
    fn on_released_wake(&self) {}
}

/// Process- or subsystem-wide strict byte budget shared across multiple connections.
pub struct ByteBudget {
    limit: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
    notify: Notify,
    observer: Option<Arc<dyn ByteBudgetObserver>>,
}

impl ByteBudget {
    /// Creates a new global byte budget enforcing `limit` bytes.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            notify: Notify::new(),
            observer: None,
        })
    }

    /// Creates a global byte budget with a [`ByteBudgetObserver`] enforcing race-free mirroring.
    pub fn with_observer(limit: usize, observer: Arc<dyn ByteBudgetObserver>) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            notify: Notify::new(),
            observer: Some(observer),
        })
    }

    /// Returns the configured global limit in bytes.
    #[inline]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Returns currently reserved bytes.
    #[inline]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Returns peak simultaneously reserved bytes.
    #[inline]
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    /// Returns currently available bytes.
    #[inline]
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.used.load(Ordering::Acquire))
    }

    /// Creates a per-connection [`ScopedByteBudget`] bounded by both `conn_limit` and `self.limit`.
    pub fn scope(self: &Arc<Self>, conn_limit: usize) -> Arc<ScopedByteBudget> {
        Arc::new(ScopedByteBudget {
            global: Arc::clone(self),
            conn_limit,
            conn_used: AtomicUsize::new(0),
            conn_notify: Notify::new(),
        })
    }

    #[inline]
    fn try_reserve_up_to(&self, want: usize) -> usize {
        if want == 0 {
            return 0;
        }
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let avail = self.limit.saturating_sub(cur);
            if avail == 0 {
                return 0;
            }
            let take = want.min(avail);
            let next = cur + take;
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    update_peak(&self.peak, next);
                    return take;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn wait_global(&self) -> Notified<'_> {
        self.notify.notified()
    }
}

/// Per-connection byte budget coupled to a parent global [`ByteBudget`].
pub struct ScopedByteBudget {
    global: Arc<ByteBudget>,
    conn_limit: usize,
    conn_used: AtomicUsize,
    conn_notify: Notify,
}

impl ScopedByteBudget {
    /// Returns the per-connection limit in bytes.
    #[inline]
    pub fn conn_limit(&self) -> usize {
        self.conn_limit
    }

    /// Returns bytes currently reserved by this connection.
    #[inline]
    pub fn conn_used(&self) -> usize {
        self.conn_used.load(Ordering::Acquire)
    }

    /// Returns currently available bytes under the tighter of connection and global limits.
    #[inline]
    pub fn available(&self) -> usize {
        let conn_avail = self
            .conn_limit
            .saturating_sub(self.conn_used.load(Ordering::Acquire));
        conn_avail.min(self.global.available())
    }

    /// Returns currently available bytes in the parent global budget.
    #[inline]
    pub fn global_available(&self) -> usize {
        self.global.available()
    }

    /// Atomically reserves between `1` and `want` bytes strictly bounded by both
    /// the per-connection and global limits.
    pub fn try_reserve_up_to(self: &Arc<Self>, want: usize) -> ReserveOutcome {
        if want == 0 {
            return ReserveOutcome::Reserved(ByteLease::new(Arc::clone(self), 0));
        }
        let mut conn_cur = self.conn_used.load(Ordering::Acquire);
        let conn_take = loop {
            let conn_avail = self.conn_limit.saturating_sub(conn_cur);
            if conn_avail == 0 {
                return ReserveOutcome::ConnFull;
            }
            let take = want.min(conn_avail);
            match self.conn_used.compare_exchange_weak(
                conn_cur,
                conn_cur + take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break take,
                Err(actual) => conn_cur = actual,
            }
        };

        let global_take = self.global.try_reserve_up_to(conn_take);
        if global_take == 0 {
            self.conn_used.fetch_sub(conn_take, Ordering::AcqRel);
            return ReserveOutcome::GlobalFull;
        }
        if global_take < conn_take {
            self.conn_used
                .fetch_sub(conn_take - global_take, Ordering::AcqRel);
        }

        // Observer is notified AFTER both internal reservations succeed so observers
        // can never witness external_used > limit.
        if let Some(obs) = &self.global.observer {
            obs.on_reserve(global_take);
        }
        ReserveOutcome::Reserved(ByteLease::new(Arc::clone(self), global_take))
    }

    /// Returns a future notified when bytes are released on this connection.
    #[inline]
    pub fn wait_conn(&self) -> Notified<'_> {
        self.conn_notify.notified()
    }

    /// Returns a future notified when bytes are released from the parent global budget.
    #[inline]
    pub fn wait_global(&self) -> Notified<'_> {
        self.global.wait_global()
    }

    #[inline]
    pub(crate) fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        // Observer decremented FIRST, then internal global and conn counters, then notify.
        if let Some(obs) = &self.global.observer {
            obs.on_release(bytes);
        }
        self.global.used.fetch_sub(bytes, Ordering::AcqRel);
        self.conn_used.fetch_sub(bytes, Ordering::AcqRel);
        self.conn_notify.notify_waiters();
        self.global.notify.notify_waiters();
        if let Some(obs) = &self.global.observer {
            obs.on_released_wake();
        }
    }
}
