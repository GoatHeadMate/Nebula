//! Unified buffer management: re-entrant scratch buffers, sharded pools, strict byte budgets, and metrics.

pub mod budget;
pub mod lease;
pub mod metrics;
pub mod pool;
pub mod scratch;

pub use budget::{
    BudgetDirection, BudgetWaitFuture, ByteBudget, ByteBudgetObserver, ReserveOutcome,
    ScopedByteBudget,
};
pub use lease::ByteLease;
pub use metrics::{BufferPoolMetrics, BufferPoolSnapshot, UdpMetrics};
pub use pool::{PooledUdpBuf, TieredBufGuard, TieredBufPool, UDP_MAX_PACKET_SIZE, UdpBufPool};
pub use scratch::{ScratchGuard, checkout_scratch};
