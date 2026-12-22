//! Combined SOCKS5 + HTTP mixed inbound listener sharing a single port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nebula_config::UserCredential;
use nebula_core::{Inbound, Result};
use nebula_sniffer::PeekStream;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;
use crate::http::handle_http_stream;
use crate::socks5::handle_socks5_stream;

/// Single-port inbound that auto-detects SOCKS5 (leading `0x05`) vs HTTP proxy traffic.
pub struct MixedInbound {
    tag: String,
    listen: SocketAddr,
    users: Vec<UserCredential>,
    udp: bool,
    handler: Arc<dyn SessionHandler>,
}

impl MixedInbound {
    /// Creates a new mixed SOCKS5 + HTTP inbound.
    pub fn new(
        tag: String,
        listen: SocketAddr,
        users: Vec<UserCredential>,
        udp: bool,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            listen,
            users,
            udp,
            handler,
        }
    }

    /// Serves mixed connections on an already-bound [`TcpListener`].
    pub async fn serve(&self, listener: TcpListener, cancel: CancellationToken) -> Result<()> {
        let local_ip = listener.local_addr()?.ip();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { continue };
                    let _ = stream.set_nodelay(true);
                    let tag = self.tag.clone();
                    let users = self.users.clone();
                    let udp = self.udp;
                    let handler = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let mut peek = PeekStream::new(stream);
                        let Ok(first) = peek.peek_bytes(1024, Duration::from_secs(5)).await else {
                            return;
                        };
                        if first.is_empty() {
                            return;
                        }
                        if first[0] == 0x05 {
                            let _ = handle_socks5_stream(
                                Box::new(peek),
                                peer,
                                local_ip,
                                &tag,
                                &users,
                                udp,
                                handler,
                            )
                            .await;
                        } else {
                            let _ = handle_http_stream(
                                Box::new(peek),
                                peer,
                                &tag,
                                &users,
                                handler,
                            )
                            .await;
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for MixedInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "mixed"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        let listener = TcpListener::bind(self.listen).await?;
        self.serve(listener, cancel).await
    }
}
