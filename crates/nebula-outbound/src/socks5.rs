//! SOCKS5 (RFC 1928 + RFC 1929) outbound supporting TCP CONNECT, UDP ASSOCIATE,
//! optional TLS, and `dialer_proxy` chaining.

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::TlsConfig;
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
    UdpBufPool,
};
use nebula_transport::{Dialer, bind_udp_socket_for, wrap_tls};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

/// Upstream SOCKS5 proxy outbound.
pub struct Socks5Outbound {
    tag: String,
    server: TargetAddr,
    username: Option<String>,
    password: Option<String>,
    tls: TlsConfig,
    udp: bool,
    dialer: Arc<dyn Dialer>,
}

impl Socks5Outbound {
    /// Creates a new SOCKS5 outbound.
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        username: Option<String>,
        password: Option<String>,
        tls: TlsConfig,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            username,
            password,
            tls,
            udp,
            dialer,
        }
    }

    async fn handshake(&self, meta: &SessionMetadata) -> Result<ProxyStream> {
        let base = self.dialer.dial_tcp(&self.server, meta).await?;
        let sni = self.server.host.to_string();
        let mut stream = wrap_tls(base, &self.tls, &sni).await?;

        let has_auth = self.username.is_some() || self.password.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;

        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 0x05 {
            return Err(NebulaError::Protocol(format!(
                "invalid SOCKS5 version reply: {}",
                choice[0]
            )));
        }
        match choice[1] {
            0x00 => {}
            0x02 => {
                let user = self.username.as_deref().unwrap_or("");
                let pass = self.password.as_deref().unwrap_or("");
                let mut req = Vec::with_capacity(3 + user.len() + pass.len());
                req.push(0x01);
                req.push(user.len() as u8);
                req.extend_from_slice(user.as_bytes());
                req.push(pass.len() as u8);
                req.extend_from_slice(pass.as_bytes());
                stream.write_all(&req).await?;
                stream.flush().await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(NebulaError::Auth("SOCKS5 authentication failed".into()));
                }
            }
            other => {
                return Err(NebulaError::Auth(format!(
                    "unsupported SOCKS5 auth method: {other:#x}"
                )));
            }
        }
        Ok(stream)
    }

    async fn send_command(
        stream: &mut ProxyStream,
        cmd: u8,
        dst: &TargetAddr,
    ) -> Result<TargetAddr> {
        let mut req = BytesMut::with_capacity(32);
        req.put_u8(0x05);
        req.put_u8(cmd);
        req.put_u8(0x00);
        dst.encode_socks5(&mut req)?;
        stream.write_all(&req).await?;
        stream.flush().await?;

        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 {
            return Err(NebulaError::Protocol(
                "invalid SOCKS5 command reply version".into(),
            ));
        }
        if head[1] != 0x00 {
            return Err(NebulaError::Protocol(format!(
                "SOCKS5 command rejected with REP={:#x}",
                head[1]
            )));
        }
        TargetAddr::decode_socks5(stream).await
    }
}

#[async_trait]
impl Outbound for Socks5Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "socks5"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let mut stream = self.handshake(meta).await?;
        let _ = Self::send_command(&mut stream, 0x01, dst).await?;
        Ok(stream)
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on SOCKS5 outbound".into(),
            ));
        }
        let mut ctrl = self.handshake(meta).await?;
        let zero = TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap());
        let bind_addr = Self::send_command(&mut ctrl, 0x03, &zero).await?;

        let relay_ip = bind_addr
            .as_ip()
            .filter(|ip| !ip.is_unspecified())
            .or_else(|| self.server.as_ip())
            .ok_or_else(|| NebulaError::Protocol("SOCKS5 UDP relay returned non-IP".into()))?;
        let relay_sock_addr = SocketAddr::new(relay_ip, bind_addr.port);

        let udp_sock = bind_udp_socket_for(
            Some(relay_sock_addr.ip()),
            relay_sock_addr.is_ipv6(),
            None,
            None,
        )?;
        udp_sock.connect(relay_sock_addr).await?;

        Ok(Box::new(Socks5UdpPacketConn {
            _ctrl: tokio::sync::Mutex::new(ctrl),
            socket: Arc::new(udp_sock),
        }))
    }
}

struct Socks5UdpPacketConn {
    _ctrl: tokio::sync::Mutex<ProxyStream>,
    socket: Arc<UdpSocket>,
}

#[async_trait]
impl PacketConn for Socks5UdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let frame = loop {
            self.socket.readable().await?;
            let mut buf = UdpBufPool::global().checkout();
            let n = match self.socket.try_recv(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            };
            if n < 4 {
                return Err(NebulaError::Protocol("truncated SOCKS5 UDP packet".into()));
            }
            if buf[2] != 0x00 {
                return Err(NebulaError::Unsupported(
                    "fragmented SOCKS5 UDP packet".into(),
                ));
            }
            break Bytes::copy_from_slice(&buf[3..n]);
        };
        let mut cursor = Cursor::new(&frame[..]);
        let src = TargetAddr::decode_socks5(&mut cursor).await?;
        let pos = cursor.position() as usize;
        Ok(Packet {
            src: Some(src.clone()),
            dst: src,
            payload: frame.slice(pos..),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let mut out = BytesMut::with_capacity(packet.payload.len() + 32);
        out.put_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(1)
        packet.dst.encode_socks5(&mut out)?;
        out.put_slice(&packet.payload);
        self.socket.send(&out).await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}
