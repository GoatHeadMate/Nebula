//! Combined SOCKS5 + HTTP mixed inbound listener sharing a single port.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use nebula_config::UserCredential;
use nebula_core::{Inbound, Result};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;
use crate::http::handle_http_stream_with_initial;
use crate::socks5::handle_socks5_stream_with_buf;

/// Single-port inbound that auto-detects SOCKS5 (leading `0x05`) vs HTTP proxy traffic.
pub struct MixedInbound {
    tag: Arc<str>,
    listen: SocketAddr,
    users: Arc<[UserCredential]>,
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
            tag: Arc::from(tag),
            listen,
            users: Arc::from(users),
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
                    let Ok((mut stream, peer)) = res else { continue };
                    let _ = stream.set_nodelay(true);
                    let tag = Arc::clone(&self.tag);
                    let users = Arc::clone(&self.users);
                    let udp = self.udp;
                    let handler = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let mut first_buf = [0u8; 512];
                        let n = match stream.try_read(&mut first_buf) {
                            Ok(n) if n > 0 => n,
                            Ok(_) => return,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                let Ok(Ok(n)) = timeout(
                                    Duration::from_secs(5),
                                    stream.read(&mut first_buf),
                                )
                                .await
                                else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                n
                            }
                            Err(_) => return,
                        };
                        if first_buf[0] == 0x05 {
                            let buf = BytesMut::from(&first_buf[..n]);
                            let _ = handle_socks5_stream_with_buf(
                                stream,
                                buf,
                                peer,
                                local_ip,
                                tag,
                                &users,
                                udp,
                                handler,
                            )
                            .await;
                        } else {
                            let _ = handle_http_stream_with_initial(
                                stream,
                                &first_buf[..n],
                                peer,
                                tag,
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
