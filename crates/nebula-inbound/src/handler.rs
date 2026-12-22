//! Inbound session dispatch trait implemented by the Nebula runtime kernel.

use async_trait::async_trait;
use nebula_core::{PacketConn, ProxyStream, Result, SessionMetadata};

/// Sink receiving accepted TCP streams and UDP packet associations from inbounds.
#[async_trait]
pub trait SessionHandler: Send + Sync {
    /// Handles an accepted TCP session once the inbound has identified its destination.
    async fn handle_tcp(&self, stream: ProxyStream, meta: SessionMetadata) -> Result<()>;
    /// Handles an accepted UDP association once established by an inbound.
    async fn handle_udp(&self, client: Box<dyn PacketConn>, meta: SessionMetadata) -> Result<()>;
}
