//! Directional strict byte budgets with guaranteed RX/TX floors and fair FIFO wakeups.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use super::lease::ByteLease;
use super::metrics::update_peak;

/// Traffic direction tracked separately inside a [`ByteBudget`] / [`ScopedByteBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDirection {
    /// Client -> handler receive direction.
    Rx,
    /// Handler -> client transmit direction.
    Tx,
}

impl BudgetDirection {
    #[inline]
    pub(crate) const fn opposite(self) -> Self {
        match self {
            Self::Rx => Self::Tx,
            Self::Tx => Self::Rx,
        }
    }
}

/// Outcome of attempting to reserve bytes from a [`ScopedByteBudget`].
pub enum ReserveOutcome {
    /// Reserved `1..=want` bytes strictly within both per-connection and global limits.
    Reserved(ByteLease),
    /// Per-connection directional or total byte budget is currently full.
    ConnFull,
    /// Global directional or total byte budget is currently full.
    GlobalFull,
}

/// Observer notified strictly after internal budget reservation and before internal release.
///
/// This guarantees external counters observe `0 <= external_used <= internal_used <= limit`.
pub trait ByteBudgetObserver: Send + Sync {
    /// Called immediately after `bytes` are committed against both connection and global limits.
    fn on_reserve(&self, bytes: usize);
    /// Called immediately before `bytes` are returned to internal counters.
    fn on_release(&self, bytes: usize);
    /// Called after bytes are returned and internal counters are updated to wake paused RX flows.
    fn on_released_wake(&self, _dir: BudgetDirection) {}
}

struct WaitEntry {
    id: u64,
    wanted: usize,
    waker: Option<Waker>,
}

#[derive(Default)]
struct FairWaitQueue {
    count: AtomicUsize,
    next_id: AtomicU64,
    entries: Mutex<VecDeque<WaitEntry>>,
}

impl FairWaitQueue {
    const fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            entries: Mutex::new(VecDeque::new()),
        }
    }

    #[inline]
    fn has_waiters(&self) -> bool {
        self.count.load(Ordering::SeqCst) > 0
    }

    fn register_or_poll(
        &self,
        existing_id: &mut Option<u64>,
        wanted: usize,
        waker: &Waker,
    ) -> bool {
        let mut q = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = *existing_id {
            if let Some(entry) = q.iter_mut().find(|e| e.id == id && e.waker.is_some()) {
                if let Some(existing_waker) = entry.waker.as_mut()
                    && !existing_waker.will_wake(waker)
                {
                    existing_waker.clone_from(waker);
                }
                return false;
            }
            // Already popped & woken by releaser.
            *existing_id = None;
            return true;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        q.push_back(WaitEntry {
            id,
            wanted: wanted.max(1),
            waker: Some(waker.clone()),
        });
        self.count.fetch_add(1, Ordering::SeqCst);
        *existing_id = Some(id);
        false
    }

    fn cancel(&self, existing_id: &mut Option<u64>) -> bool {
        let Some(id) = existing_id.take() else {
            return false;
        };
        let mut q = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = q.iter_mut().find(|e| e.id == id && e.waker.is_some()) {
            entry.waker = None;
            let live = self.count.fetch_sub(1, Ordering::SeqCst) - 1;
            if q.len() > 64 && live * 2 < q.len() {
                q.retain(|e| e.waker.is_some());
            }
            true
        } else {
            false
        }
    }

    /// Wakes only enough FIFO waiters to consume `avail` bytes (always at least one if `avail > 0`).
    fn wake_up_to(&self, avail: usize) {
        if avail == 0 || !self.has_waiters() {
            return;
        }
        // Most releases notify just one writer. Keep its waker on the stack.
        let mut first = None;
        let mut others = Vec::new();
        {
            let mut q = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let mut rem = avail;
            while let Some(front) = q.front() {
                if front.waker.is_none() {
                    q.pop_front();
                    continue;
                }
                if first.is_none() || front.wanted <= rem {
                    let entry = q.pop_front().unwrap();
                    let waker = entry.waker.expect("checked Some");
                    self.count.fetch_sub(1, Ordering::SeqCst);
                    rem = rem.saturating_sub(entry.wanted);
                    if first.is_none() {
                        first = Some(waker);
                    } else {
                        others.push(waker);
                    }
                    if rem == 0 {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        for w in first.into_iter().chain(others) {
            w.wake();
        }
    }
}

#[inline]
fn pack_used(rx: u32, tx: u32) -> u64 {
    (u64::from(rx) << 32) | u64::from(tx)
}

#[inline]
fn unpack_used(packed: u64) -> (usize, usize) {
    ((packed >> 32) as usize, (packed & 0xFFFF_FFFF) as usize)
}

#[inline]
fn compute_floor(limit: usize) -> usize {
    if limit <= 1 { 0 } else { (limit / 4).max(1) }
}

#[inline]
fn available_in_packed(limit: usize, floor: usize, packed: u64, dir: BudgetDirection) -> usize {
    let (rx, tx) = unpack_used(packed);
    let total_avail = limit.saturating_sub(rx.saturating_add(tx));
    let dir_cap = limit.saturating_sub(floor);
    let dir_used = match dir {
        BudgetDirection::Rx => rx,
        BudgetDirection::Tx => tx,
    };
    total_avail.min(dir_cap.saturating_sub(dir_used))
}

#[inline]
fn add_packed(packed: u64, dir: BudgetDirection, delta: usize) -> u64 {
    let (rx, tx) = unpack_used(packed);
    match dir {
        BudgetDirection::Rx => pack_used((rx + delta) as u32, tx as u32),
        BudgetDirection::Tx => pack_used(rx as u32, (tx + delta) as u32),
    }
}

#[inline]
fn sub_packed(packed: u64, dir: BudgetDirection, delta: usize) -> u64 {
    let (rx, tx) = unpack_used(packed);
    match dir {
        BudgetDirection::Rx => pack_used(rx.saturating_sub(delta) as u32, tx as u32),
        BudgetDirection::Tx => pack_used(rx as u32, tx.saturating_sub(delta) as u32),
    }
}

#[inline]
fn cas_reserve_packed(
    word: &AtomicU64,
    limit: usize,
    floor: usize,
    dir: BudgetDirection,
    want: usize,
) -> usize {
    if want == 0 {
        return 0;
    }
    let mut cur = word.load(Ordering::Acquire);
    loop {
        let avail = available_in_packed(limit, floor, cur, dir);
        if avail == 0 {
            return 0;
        }
        let take = want.min(avail);
        let next = add_packed(cur, dir, take);
        match word.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Acquire) {
            Ok(_) => return take,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn atomic_sub_packed(word: &AtomicU64, dir: BudgetDirection, delta: usize) -> u64 {
    let mut cur = word.load(Ordering::Acquire);
    loop {
        let next = sub_packed(cur, dir, delta);
        match word.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Acquire) {
            Ok(_) => return next,
            Err(actual) => cur = actual,
        }
    }
}

/// Process- or subsystem-wide strict byte budget with guaranteed RX/TX floors
/// (25% RX floor, 25% TX floor, 50% shared elastic pool) and fair FIFO wakeups.
pub struct ByteBudget {
    limit: usize,
    floor: usize,
    /// Packed `(rx_used: u32, tx_used: u32)`.
    used: AtomicU64,
    peak: AtomicUsize,
    rx_waiters: FairWaitQueue,
    tx_waiters: FairWaitQueue,
    observer: Option<Arc<dyn ByteBudgetObserver>>,
}

impl ByteBudget {
    /// Creates a new global byte budget enforcing `limit` bytes.
    pub fn new(limit: usize) -> Arc<Self> {
        let clamped = limit.min(u32::MAX as usize);
        Arc::new(Self {
            limit: clamped,
            floor: compute_floor(clamped),
            used: AtomicU64::new(0),
            peak: AtomicUsize::new(0),
            rx_waiters: FairWaitQueue::new(),
            tx_waiters: FairWaitQueue::new(),
            observer: None,
        })
    }

    /// Creates a global byte budget with a [`ByteBudgetObserver`] enforcing race-free mirroring.
    pub fn with_observer(limit: usize, observer: Arc<dyn ByteBudgetObserver>) -> Arc<Self> {
        let clamped = limit.min(u32::MAX as usize);
        Arc::new(Self {
            limit: clamped,
            floor: compute_floor(clamped),
            used: AtomicU64::new(0),
            peak: AtomicUsize::new(0),
            rx_waiters: FairWaitQueue::new(),
            tx_waiters: FairWaitQueue::new(),
            observer: Some(observer),
        })
    }

    /// Returns the configured global limit in bytes.
    #[inline]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Returns total currently reserved bytes (RX + TX).
    #[inline]
    pub fn used(&self) -> usize {
        let (rx, tx) = unpack_used(self.used.load(Ordering::Acquire));
        rx + tx
    }

    /// Returns peak simultaneously reserved bytes (RX + TX).
    #[inline]
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    /// Returns currently available bytes for `dir` respecting the opposite direction's floor.
    #[inline]
    pub fn available_for(&self, dir: BudgetDirection) -> usize {
        available_in_packed(
            self.limit,
            self.floor,
            self.used.load(Ordering::SeqCst),
            dir,
        )
    }

    /// Returns currently available bytes for RX.
    #[inline]
    pub fn available(&self) -> usize {
        self.available_for(BudgetDirection::Rx)
    }

    #[inline]
    fn waiters(&self, dir: BudgetDirection) -> &FairWaitQueue {
        match dir {
            BudgetDirection::Rx => &self.rx_waiters,
            BudgetDirection::Tx => &self.tx_waiters,
        }
    }

    /// Creates a per-connection [`ScopedByteBudget`] bounded by both `conn_limit` and `self.limit`.
    pub fn scope(self: &Arc<Self>, conn_limit: usize) -> Arc<ScopedByteBudget> {
        let clamped = conn_limit.min(u32::MAX as usize);
        Arc::new(ScopedByteBudget {
            global: Arc::clone(self),
            conn_limit: clamped,
            conn_floor: compute_floor(clamped),
            conn_used: AtomicU64::new(0),
            rx_waiters: FairWaitQueue::new(),
            tx_waiters: FairWaitQueue::new(),
        })
    }

    #[inline]
    fn try_reserve_up_to(&self, dir: BudgetDirection, want: usize) -> usize {
        let take = cas_reserve_packed(&self.used, self.limit, self.floor, dir, want);
        if take > 0 {
            let (rx, tx) = unpack_used(self.used.load(Ordering::Relaxed));
            update_peak(&self.peak, rx + tx);
        }
        take
    }
}

/// Per-connection directional byte budget coupled to a parent global [`ByteBudget`].
pub struct ScopedByteBudget {
    global: Arc<ByteBudget>,
    conn_limit: usize,
    conn_floor: usize,
    /// Packed `(rx_used: u32, tx_used: u32)`.
    conn_used: AtomicU64,
    rx_waiters: FairWaitQueue,
    tx_waiters: FairWaitQueue,
}

impl ScopedByteBudget {
    /// Returns the per-connection limit in bytes.
    #[inline]
    pub fn conn_limit(&self) -> usize {
        self.conn_limit
    }

    /// Returns total bytes currently reserved by this connection (RX + TX).
    #[inline]
    pub fn conn_used(&self) -> usize {
        let (rx, tx) = unpack_used(self.conn_used.load(Ordering::Acquire));
        rx + tx
    }

    /// Returns currently available bytes for `dir` under this connection's own limit only.
    #[inline]
    pub fn conn_available_for(&self, dir: BudgetDirection) -> usize {
        available_in_packed(
            self.conn_limit,
            self.conn_floor,
            self.conn_used.load(Ordering::SeqCst),
            dir,
        )
    }

    /// Returns currently available bytes for `dir` under both connection and global limits.
    #[inline]
    pub fn available_for(&self, dir: BudgetDirection) -> usize {
        self.conn_available_for(dir)
            .min(self.global.available_for(dir))
    }

    /// Returns currently available bytes for RX under both connection and global limits.
    #[inline]
    pub fn available(&self) -> usize {
        self.available_for(BudgetDirection::Rx)
    }

    /// Returns currently available bytes in the parent global budget for `dir`.
    #[inline]
    pub fn global_available_for(&self, dir: BudgetDirection) -> usize {
        self.global.available_for(dir)
    }

    #[inline]
    fn waiters(&self, dir: BudgetDirection) -> &FairWaitQueue {
        match dir {
            BudgetDirection::Rx => &self.rx_waiters,
            BudgetDirection::Tx => &self.tx_waiters,
        }
    }

    /// Atomically reserves between `1` and `want` bytes strictly bounded by both
    /// the per-connection and global directional limits.
    pub fn try_reserve_up_to_dir(
        self: &Arc<Self>,
        dir: BudgetDirection,
        want: usize,
    ) -> ReserveOutcome {
        if want == 0 {
            return ReserveOutcome::Reserved(ByteLease::new(Arc::clone(self), dir, 0));
        }
        let conn_take =
            cas_reserve_packed(&self.conn_used, self.conn_limit, self.conn_floor, dir, want);
        if conn_take == 0 {
            return ReserveOutcome::ConnFull;
        }

        let global_take = self.global.try_reserve_up_to(dir, conn_take);
        if global_take < conn_take {
            // Another task can observe ConnFull during the speculative reservation.
            // Return unused local capacity without touching committed byte counters.
            let after = atomic_sub_packed(&self.conn_used, dir, conn_take - global_take);
            self.wake_local(dir, after);
            if global_take == 0 {
                return ReserveOutcome::GlobalFull;
            }
        }

        // Observer is notified AFTER both internal reservations succeed so observers
        // can never witness external_used > limit.
        if let Some(obs) = &self.global.observer {
            obs.on_reserve(global_take);
        }
        ReserveOutcome::Reserved(ByteLease::new(Arc::clone(self), dir, global_take))
    }

    /// Legacy RX reservation helper preserving compatibility.
    #[inline]
    pub fn try_reserve_up_to(self: &Arc<Self>, want: usize) -> ReserveOutcome {
        self.try_reserve_up_to_dir(BudgetDirection::Rx, want)
    }

    /// Returns a cancellation-safe fair FIFO wait future for this connection's own budget.
    pub fn wait_conn(self: &Arc<Self>, dir: BudgetDirection, wanted: usize) -> BudgetWaitFuture {
        BudgetWaitFuture {
            budget: Arc::clone(self),
            dir,
            is_global: false,
            wanted,
            entry_id: None,
        }
    }

    /// Returns a cancellation-safe fair FIFO wait future for the parent global budget.
    pub fn wait_global(self: &Arc<Self>, dir: BudgetDirection, wanted: usize) -> BudgetWaitFuture {
        BudgetWaitFuture {
            budget: Arc::clone(self),
            dir,
            is_global: true,
            wanted,
            entry_id: None,
        }
    }

    #[inline]
    fn wake_local(&self, dir: BudgetDirection, conn_after: u64) {
        let opp = dir.opposite();
        // Wake per-connection waiters strictly against local connection availability
        // so a conn-waiter woken while global is still full transitions to wait_global().
        if self.waiters(dir).has_waiters() {
            let avail = available_in_packed(self.conn_limit, self.conn_floor, conn_after, dir);
            self.waiters(dir).wake_up_to(avail);
        }
        if self.waiters(opp).has_waiters() {
            let avail = available_in_packed(self.conn_limit, self.conn_floor, conn_after, opp);
            self.waiters(opp).wake_up_to(avail);
        }
    }

    #[inline]
    pub(crate) fn release(&self, dir: BudgetDirection, bytes: usize) {
        if bytes == 0 {
            return;
        }
        // Observer decremented FIRST, then internal global and conn counters, then fair wake.
        if let Some(obs) = &self.global.observer {
            obs.on_release(bytes);
        }
        let global_after = atomic_sub_packed(&self.global.used, dir, bytes);
        let conn_after = atomic_sub_packed(&self.conn_used, dir, bytes);

        let opp = dir.opposite();
        self.wake_local(dir, conn_after);
        if self.global.waiters(dir).has_waiters() {
            let avail =
                available_in_packed(self.global.limit, self.global.floor, global_after, dir);
            self.global.waiters(dir).wake_up_to(avail);
        }
        if self.global.waiters(opp).has_waiters() {
            let avail =
                available_in_packed(self.global.limit, self.global.floor, global_after, opp);
            self.global.waiters(opp).wake_up_to(avail);
        }
        if let Some(obs) = &self.global.observer {
            obs.on_released_wake(dir);
        }
    }
}

/// Cancellation-safe fair FIFO wait future backed by [`ScopedByteBudget`].
pub struct BudgetWaitFuture {
    budget: Arc<ScopedByteBudget>,
    dir: BudgetDirection,
    is_global: bool,
    wanted: usize,
    entry_id: Option<u64>,
}

impl BudgetWaitFuture {
    /// Retry the actual reservation after a notification. A notification does not
    /// own any bytes. The other limit may have changed since we went to sleep.
    /// On Ready, discard this waiter and use the returned outcome for the next step.
    pub fn poll_reserve(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<ReserveOutcome> {
        std::task::ready!(Pin::new(&mut *self).poll(cx));
        let outcome = self.budget.try_reserve_up_to_dir(self.dir, want);
        let queue = wait_queue_for(&self.budget, self.dir, self.is_global);
        if queue.has_waiters() && self.wait_available() > 0 {
            // Pass the baton to just one FIFO successor. It will check both
            // limits again and pass on any remaining capacity after its attempt.
            queue.wake_up_to(1);
        }
        Poll::Ready(outcome)
    }

    #[inline]
    fn wait_available(&self) -> usize {
        if self.is_global {
            self.budget.global.available_for(self.dir)
        } else {
            self.budget.conn_available_for(self.dir)
        }
    }
}

#[inline]
fn wait_queue_for(
    budget: &ScopedByteBudget,
    dir: BudgetDirection,
    is_global: bool,
) -> &FairWaitQueue {
    if is_global {
        budget.global.waiters(dir)
    } else {
        budget.waiters(dir)
    }
}

impl Future for BudgetWaitFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let queue = wait_queue_for(&this.budget, this.dir, this.is_global);
        if this.wait_available() > 0 {
            queue.cancel(&mut this.entry_id);
            return Poll::Ready(());
        }
        if queue.register_or_poll(&mut this.entry_id, this.wanted, cx.waker()) {
            return Poll::Ready(());
        }
        // A release can race with registration.
        if this.wait_available() > 0 {
            queue.cancel(&mut this.entry_id);
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl Drop for BudgetWaitFuture {
    fn drop(&mut self) {
        // Only a pending poll leaves an ID. If it was already removed, the
        // releaser selected this waiter, but the caller cancelled before retrying.
        if self.entry_id.is_some() {
            let queue = wait_queue_for(&self.budget, self.dir, self.is_global);
            if !queue.cancel(&mut self.entry_id) {
                queue.wake_up_to(self.wait_available());
            }
        }
    }
}
