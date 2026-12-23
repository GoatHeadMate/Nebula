//! Compatibility re-exports for pooled UDP receive buffers and metrics.
//!
//! Implementations live in [`crate::buffer`].

pub use crate::buffer::{PooledUdpBuf, UDP_MAX_PACKET_SIZE, UdpBufPool, UdpMetrics};
