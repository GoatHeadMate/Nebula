//! Fixed-target tunnel (port-forwarding) inbound for TCP and UDP with client-keyed NAT sessions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use nebula_core::{Inbound, Network, Packet, PacketConn, Result, SessionMetadata, TargetAddr};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;

const TUNNEL_UDP_QUEUE_CAP: usize = 64;
const TUNNEL_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Forwards every accepted connection/datagram to a fixed destination [`TargetAddr`].
pub struct TunnelInbound {
    tag: String,
    listen: SocketAddr,
    target: TargetAddr,
    udp: bool,
    handler: Arc<dyn SessionHandler>,
}

impl TunnelInbound {
    /// Creates a new tunnel inbound.
    pub fn new(
        tag: String,
        listen: SocketAddr,
        target: TargetAddr,
        udp: bool,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            listen,
            target,
            udp,
            handler,
        }
    }

    /// Serves TCP (and optionally UDP) forwarding on pre-bound sockets.
    pub async fn serve(
        &self,
        tcp: TcpListener,
        udp_sock: Option<Arc<UdpSocket>>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let tag = self.tag.clone();
        let target = self.target.clone();
        let handler = Arc::clone(&self.handler);
        let c_udp = cancel.clone();

        let udp_task = udp_sock.map(|sock| {
            let tag = tag.clone();
            let target = target.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                let mut sessions: HashMap<SocketAddr, mpsc::Sender<Packet>> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = c_udp.cancelled() => break,
                        res = sock.recv_from(&mut buf) => {
                            let Ok((n, peer)) = res else { continue };
                            sessions.retain(|_, tx| !tx.is_closed());
                            let pkt = Packet {
                                src: Some(TargetAddr::from_socket_addr(peer)),
                                dst: target.clone(),
                                payload: Bytes::copy_from_slice(&buf[..n]),
                            };
                            if let Some(tx) = sessions.get(&peer) {
                                let _ = tx.try_send(pkt);
                                continue;
                            }
                            let (tx, rx) = mpsc::channel(TUNNEL_UDP_QUEUE_CAP);
                            let _ = tx.try_send(pkt);
                            sessions.insert(peer, tx);
                            let pc = Box::new(TunnelUdpPacketConn {
                                socket: Arc::clone(&sock),
                                peer,
                                rx: Mutex::new(rx),
                            });
                            let meta = SessionMetadata::new(&tag, "tunnel", Network::Udp, peer, target.clone());
                            let h = Arc::clone(&handler);
                            tokio::spawn(async move {
                                let _ = h.handle_udp(pc, meta).await;
                            });
                        }
                    }
                }
            })
        });

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = tcp.accept() => {
                    let Ok((stream, peer)) = res else { continue };
                    let meta = SessionMetadata::new(&tag, "tunnel", Network::Tcp, peer, target.clone());
                    let h = Arc::clone(&handler);
                    tokio::spawn(async move {
                        let _ = h.handle_tcp(Box::new(stream), meta).await;
                    });
                }
            }
        }
        if let Some(t) = udp_task {
            t.abort();
        }
        Ok(())
    }
}

struct TunnelUdpPacketConn {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    rx: Mutex<mpsc::Receiver<Packet>>,
}

#[async_trait]
impl PacketConn for TunnelUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut rx = self.rx.lock().await;
        match tokio::time::timeout(TUNNEL_UDP_IDLE_TIMEOUT, rx.recv()).await {
            Ok(Some(pkt)) => Ok(pkt),
            Ok(None) => Err(nebula_core::NebulaError::Closed(
                "tunnel UDP session closed".into(),
            )),
            Err(_) => Err(nebula_core::NebulaError::Timeout(
                "tunnel UDP session idle timeout".into(),
            )),
        }
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        self.socket.send_to(&packet.payload, self.peer).await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[async_trait]
impl Inbound for TunnelInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tunnel"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        let tcp = TcpListener::bind(self.listen).await?;
        let udp_sock = if self.udp {
            Some(Arc::new(UdpSocket::bind(self.listen).await?))
        } else {
            None
        };
        self.serve(tcp, udp_sock, cancel).await
    }
}
