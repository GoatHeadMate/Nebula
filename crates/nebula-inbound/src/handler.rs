//! Inbound session dispatch trait implemented by the Nebula runtime kernel.

use async_trait::async_trait;
use nebula_core::{PacketConn, ProxyStream, Result, SessionMetadata};

/// Sink receiving accepted TCP streams and UDP packet associations from inbounds.
#[async_trait]
pub trait SessionHandler: Send + Sync {
    /// Handles an accepted TCP session once the inbound has identified its destination.
    async fn handle_tcp(&self, stream: ProxyStream, meta: SessionMetadata) -> Result<()>;
    /// Optional native `TcpStream` fast path avoiding `Box<dyn AsyncStream>` dynamic dispatch.
    async fn handle_tcp_native(
        &self,
        stream: tokio::net::TcpStream,
        meta: SessionMetadata,
    ) -> Result<()> {
        self.handle_tcp(Box::new(stream), meta).await
    }
    /// Handles an accepted UDP association once established by an inbound.
    async fn handle_udp(&self, client: Box<dyn PacketConn>, meta: SessionMetadata) -> Result<()>;
}
