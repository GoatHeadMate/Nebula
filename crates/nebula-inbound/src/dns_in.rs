//! Built-in DNS server wrapped as a Nebula [`Inbound`].

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use nebula_core::{Inbound, Result};
use nebula_dns::{DnsServer, NebulaDnsResolver};
use tokio_util::sync::CancellationToken;

/// DNS inbound listener backed by [`nebula_dns::DnsServer`].
pub struct DnsInbound {
    tag: String,
    server: DnsServer,
}

impl DnsInbound {
    /// Creates a new DNS inbound.
    pub fn new(
        tag: String,
        resolver: Arc<NebulaDnsResolver>,
        listen: SocketAddr,
        enable_tcp: bool,
    ) -> Self {
        Self::from_shared(tag, Arc::new(ArcSwap::from(resolver)), listen, enable_tcp)
    }

    /// Creates a hot-reloadable DNS inbound sharing an [`ArcSwap<NebulaDnsResolver>`].
    pub fn from_shared(
        tag: String,
        resolver: Arc<ArcSwap<NebulaDnsResolver>>,
        listen: SocketAddr,
        enable_tcp: bool,
    ) -> Self {
        Self {
            tag,
            server: DnsServer::from_shared(resolver, listen, enable_tcp),
        }
    }
}

#[async_trait]
impl Inbound for DnsInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "dns"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        self.server.run(cancel).await
    }
}
