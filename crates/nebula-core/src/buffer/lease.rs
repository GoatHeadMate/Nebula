//! RAII byte-quota lease backed by [`ScopedByteBudget`].

use std::sync::Arc;

use super::budget::{BudgetDirection, ScopedByteBudget};

/// RAII handle representing `bytes` currently reserved from a [`ScopedByteBudget`].
///
/// Any un-released bytes are automatically returned when the lease is dropped
/// (including on task cancellation, I/O error, or abrupt disconnect).
pub struct ByteLease {
    budget: Arc<ScopedByteBudget>,
    dir: BudgetDirection,
    bytes: usize,
}

impl ByteLease {
    #[inline]
    pub(crate) fn new(budget: Arc<ScopedByteBudget>, dir: BudgetDirection, bytes: usize) -> Self {
        Self { budget, dir, bytes }
    }

    /// Returns the direction credited when this lease releases quota.
    #[inline]
    pub fn direction(&self) -> BudgetDirection {
        self.dir
    }

    /// Returns the number of bytes currently held by this lease.
    #[inline]
    pub fn len(&self) -> usize {
        self.bytes
    }

    /// Returns `true` if no bytes remain held by this lease.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }

    /// Immediately releases up to `n` bytes back to the owning budgets and wakes fair waiters.
    #[inline]
    pub fn release(&mut self, n: usize) {
        let drop_n = n.min(self.bytes);
        if drop_n > 0 {
            self.bytes -= drop_n;
            self.budget.release(self.dir, drop_n);
        }
    }

    /// Splits off `n` bytes into a new [`ByteLease`] without any atomic traffic.
    #[inline]
    pub fn split_to(&mut self, n: usize) -> Self {
        let take = n.min(self.bytes);
        self.bytes -= take;
        Self {
            budget: Arc::clone(&self.budget),
            dir: self.dir,
            bytes: take,
        }
    }

    /// Transfers `other`'s reserved bytes into `self` with zero atomic traffic.
    ///
    /// Panics if `other` belongs to a different [`ScopedByteBudget`] or direction.
    #[inline]
    pub fn merge(&mut self, mut other: Self) {
        assert!(
            Arc::ptr_eq(&self.budget, &other.budget),
            "cannot merge ByteLease from different ScopedByteBudget"
        );
        assert_eq!(
            self.dir, other.dir,
            "cannot merge ByteLease with different BudgetDirection"
        );
        self.bytes += other.bytes;
        other.bytes = 0;
    }
}

impl Drop for ByteLease {
    fn drop(&mut self) {
        let rem = self.bytes;
        if rem > 0 {
            self.bytes = 0;
            self.budget.release(self.dir, rem);
        }
    }
}
