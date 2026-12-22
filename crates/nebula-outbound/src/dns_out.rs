//! Virtual DNS outbound intercepting TCP/UDP DNS packets into [`DnsResolver::exchange_raw`].

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use nebula_core::{
    DnsResolver, NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata,
    TargetAddr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::sync::mpsc;

/// Virtual outbound forwarding DNS queries directly into Nebula's built-in DNS engine.
pub struct DnsOutbound {
    tag: String,
    resolver: Arc<dyn DnsResolver>,
}

impl DnsOutbound {
    /// Creates a new virtual DNS outbound.
    pub fn new(tag: impl Into<String>, resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            tag: tag.into(),
            resolver,
        }
    }
}

#[async_trait]
impl Outbound for DnsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "dns"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, _dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        let (client, mut server) = tokio::io::duplex(8192);
        let resolver = Arc::clone(&self.resolver);
        tokio::spawn(async move {
            let mut len_buf = [0u8; 2];
            while server.read_exact(&mut len_buf).await.is_ok() {
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut query = vec![0u8; qlen];
                if server.read_exact(&mut query).await.is_err() {
                    break;
                }
                match resolver.exchange_raw(&query).await {
                    Ok(reply) => {
                        let Ok(rlen) = u16::try_from(reply.len()) else {
                            break;
                        };
                        if server.write_all(&rlen.to_be_bytes()).await.is_err()
                            || server.write_all(&reply).await.is_err()
                            || server.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        let (tx, rx) = mpsc::channel(64);
        Ok(Box::new(DnsVirtualPacketConn {
            resolver: Arc::clone(&self.resolver),
            tx,
            rx: Mutex::new(rx),
        }))
    }
}

struct DnsVirtualPacketConn {
    resolver: Arc<dyn DnsResolver>,
    tx: mpsc::Sender<Packet>,
    rx: Mutex<mpsc::Receiver<Packet>>,
}

#[async_trait]
impl PacketConn for DnsVirtualPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| NebulaError::Closed("DNS virtual packet conn closed".into()))
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let reply = self.resolver.exchange_raw(&packet.payload).await?;
        let resp = Packet {
            src: Some(packet.dst),
            dst: packet
                .src
                .unwrap_or_else(|| TargetAddr::from_socket_addr("127.0.0.1:0".parse().unwrap())),
            payload: Bytes::from(reply),
        };
        let _ = self.tx.send(resp).await;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}
