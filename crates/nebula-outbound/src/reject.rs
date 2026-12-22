//! Reject and silent RejectDrop outbounds that deny matched traffic.

use async_trait::async_trait;
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use tokio::sync::Notify;

/// Outbound that rejects every connection attempt.
pub struct RejectOutbound {
    tag: String,
}

impl RejectOutbound {
    /// Creates a new reject outbound.
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

#[async_trait]
impl Outbound for RejectOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "reject"
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn dial_tcp(&self, dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        Err(NebulaError::Rejected(format!(
            "rejected TCP connection to {dst}"
        )))
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        Err(NebulaError::Rejected(format!(
            "rejected UDP session to {dst}"
        )))
    }
}

/// Outbound that silently drops matched traffic (matching mihomo's `REJECT-DROP`).
///
/// For UDP (e.g., blocking QUIC/HTTP3 on UDP 443), `dial_udp` returns a silent sink
/// [`PacketConn`] that discards outbound datagrams without returning errors or ICMP unreachable.
pub struct RejectDropOutbound {
    tag: String,
}

impl RejectDropOutbound {
    /// Creates a new silent reject-drop outbound.
    pub fn new(tag: impl Into<String>) -> Self {
        Self { tag: tag.into() }
    }
}

#[async_trait]
impl Outbound for RejectDropOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "reject_drop"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        Err(NebulaError::Rejected(format!(
            "dropped TCP connection to {dst}"
        )))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        Ok(Box::new(DropPacketConn {
            closed: Notify::new(),
        }))
    }
}

struct DropPacketConn {
    closed: Notify,
}

#[async_trait]
impl PacketConn for DropPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        self.closed.notified().await;
        Err(NebulaError::Closed("reject_drop UDP sink closed".into()))
    }

    async fn send_packet(&self, _packet: Packet) -> Result<()> {
        Ok(())
    }

    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        self.closed.notify_waiters();
        Ok(())
    }
}
