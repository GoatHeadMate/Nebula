//! Reject outbound that immediately denies matched traffic.

use async_trait::async_trait;
use nebula_core::{
    NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};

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
