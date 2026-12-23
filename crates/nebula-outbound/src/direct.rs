//! Direct TCP/UDP outbound connecting straight to target endpoints.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use nebula_core::{
    DnsResolver, NebulaError, Outbound, Packet, PacketConn, ProxyStream, ResolveStrategy, Result,
    SessionMetadata, TargetAddr, UdpBufPool,
};
use nebula_transport::{Dialer, DirectDialer, bind_udp_socket_for};
use tokio::net::UdpSocket;

/// Outbound that establishes direct TCP and UDP connections without a proxy hop.
pub struct DirectOutbound {
    tag: String,
    dialer: DirectDialer,
    resolver: Option<Arc<dyn DnsResolver>>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    udp: bool,
}

impl DirectOutbound {
    /// Creates a new direct outbound.
    pub fn new(
        tag: impl Into<String>,
        resolver: Option<Arc<dyn DnsResolver>>,
        interface: Option<String>,
        routing_mark: Option<u32>,
        tcp_concurrent: bool,
        udp: bool,
    ) -> Self {
        let dialer = DirectDialer::new(
            resolver.clone(),
            interface.clone(),
            routing_mark,
            tcp_concurrent,
            Duration::from_secs(10),
        );
        Self {
            tag: tag.into(),
            dialer,
            resolver,
            interface,
            routing_mark,
            udp,
        }
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "direct"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.dialer.dial_tcp(dst, meta).await
    }

    async fn dial_tcp_native(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Option<Result<tokio::net::TcpStream>> {
        Some(self.dialer.dial_tcp_native(dst, meta).await)
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on direct outbound".into(),
            ));
        }
        let ipv6 = dst.as_ip().is_some_and(|ip| ip.is_ipv6());
        let socket = bind_udp_socket_for(
            dst.as_ip(),
            ipv6,
            self.routing_mark,
            self.interface.as_deref(),
        )?;
        Ok(Box::new(DirectUdpPacketConn {
            socket: Arc::new(socket),
            resolver: self.resolver.clone(),
        }))
    }
}

struct DirectUdpPacketConn {
    socket: Arc<UdpSocket>,
    resolver: Option<Arc<dyn DnsResolver>>,
}

#[async_trait]
impl PacketConn for DirectUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let (src, payload) = loop {
            self.socket.readable().await?;
            let mut buf = UdpBufPool::global().checkout();
            match self.socket.try_recv_from(&mut buf) {
                Ok((n, src)) => break (src, Bytes::copy_from_slice(&buf[..n])),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            }
        };
        let local = self
            .socket
            .local_addr()
            .map(TargetAddr::from_socket_addr)
            .unwrap_or_else(|_| TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap()));
        Ok(Packet {
            src: Some(TargetAddr::from_socket_addr(src)),
            dst: local,
            payload,
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let addr: SocketAddr = if let Some(ip) = packet.dst.as_ip() {
            SocketAddr::new(ip, packet.dst.port)
        } else {
            let dom = packet
                .dst
                .as_domain()
                .ok_or_else(|| NebulaError::Protocol("missing UDP target host".into()))?;
            if let Some(resolver) = &self.resolver {
                let ips = resolver
                    .resolve_ips(dom, ResolveStrategy::PreferIpv4)
                    .await?;
                let ip = ips
                    .into_iter()
                    .next()
                    .ok_or_else(|| NebulaError::Dns(format!("no IP for UDP target {dom}")))?;
                SocketAddr::new(ip, packet.dst.port)
            } else {
                tokio::net::lookup_host((dom, packet.dst.port))
                    .await?
                    .next()
                    .ok_or_else(|| NebulaError::Dns(format!("no IP for UDP target {dom}")))?
            }
        };
        self.socket.send_to(&packet.payload, addr).await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}
