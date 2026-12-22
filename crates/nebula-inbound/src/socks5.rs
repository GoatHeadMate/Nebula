//! SOCKS5 (RFC 1928 + RFC 1929) inbound listener with TCP CONNECT and UDP ASSOCIATE.

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::UserCredential;
use nebula_core::{
    Inbound, NebulaError, Network, Packet, PacketConn, ProxyStream, Result, SessionMetadata,
    TargetAddr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;

/// Handles a single accepted SOCKS5 client stream.
pub async fn handle_socks5_stream(
    mut stream: ProxyStream,
    peer: SocketAddr,
    local_ip: std::net::IpAddr,
    tag: &str,
    users: &[UserCredential],
    udp_enabled: bool,
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(NebulaError::Protocol(format!(
            "expected SOCKS5 version 5, got {}",
            header[0]
        )));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let require_auth = !users.is_empty();
    if require_auth {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(NebulaError::Auth(
                "SOCKS5 client lacks username/password auth".into(),
            ));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        stream.flush().await?;

        let auth_ver = stream.read_u8().await?;
        if auth_ver != 0x01 {
            return Err(NebulaError::Auth(
                "invalid SOCKS5 auth subnegotiation version".into(),
            ));
        }
        let ulen = stream.read_u8().await? as usize;
        let mut user_bytes = vec![0u8; ulen];
        stream.read_exact(&mut user_bytes).await?;
        let plen = stream.read_u8().await? as usize;
        let mut pass_bytes = vec![0u8; plen];
        stream.read_exact(&mut pass_bytes).await?;
        let username = String::from_utf8_lossy(&user_bytes);
        let password = String::from_utf8_lossy(&pass_bytes);

        let ok = users
            .iter()
            .any(|c| c.username == username && c.password == password);
        stream
            .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
            .await?;
        stream.flush().await?;
        if !ok {
            return Err(NebulaError::Auth("invalid SOCKS5 credentials".into()));
        }
    } else {
        if !methods.contains(&0x00) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(NebulaError::Auth(
                "SOCKS5 client lacks NO_AUTH method".into(),
            ));
        }
        stream.write_all(&[0x05, 0x00]).await?;
        stream.flush().await?;
    }

    let mut req_head = [0u8; 3];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        return Err(NebulaError::Protocol(
            "invalid SOCKS5 request version".into(),
        ));
    }
    let cmd = req_head[1];
    let dst = TargetAddr::decode_socks5(&mut stream).await?;

    match cmd {
        0x01 => {
            // CONNECT
            let mut reply = BytesMut::with_capacity(32);
            reply.put_slice(&[0x05, 0x00, 0x00]);
            TargetAddr::from_socket_addr(SocketAddr::new(local_ip, 0)).encode_socks5(&mut reply)?;
            stream.write_all(&reply).await?;
            stream.flush().await?;

            let meta = SessionMetadata::new(tag, "socks5", Network::Tcp, peer, dst);
            handler.handle_tcp(stream, meta).await
        }
        0x03 => {
            // UDP ASSOCIATE
            if !udp_enabled {
                stream
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Err(NebulaError::Unsupported(
                    "UDP ASSOCIATE disabled on inbound".into(),
                ));
            }
            let bind_addr = SocketAddr::new(local_ip, 0);
            let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            let relay_addr = udp_sock.local_addr()?;

            let mut reply = BytesMut::with_capacity(32);
            reply.put_slice(&[0x05, 0x00, 0x00]);
            TargetAddr::from_socket_addr(relay_addr).encode_socks5(&mut reply)?;
            stream.write_all(&reply).await?;
            stream.flush().await?;

            let client_hint = dst
                .as_ip()
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| SocketAddr::new(ip, dst.port));
            let client_pc = Box::new(Socks5InboundPacketConn {
                socket: udp_sock,
                client_addr: Mutex::new(client_hint),
            });
            let meta = SessionMetadata::new(tag, "socks5", Network::Udp, peer, dst);
            let relay_task = tokio::spawn(async move {
                let _ = handler.handle_udp(client_pc, meta).await;
            });

            // Keep UDP association alive until TCP control channel closes.
            let mut drain = [0u8; 64];
            loop {
                match tokio::time::timeout(Duration::from_secs(300), stream.read(&mut drain)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(_)) => {}
                }
            }
            relay_task.abort();
            Ok(())
        }
        other => {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Err(NebulaError::Unsupported(format!(
                "unsupported SOCKS5 CMD {other:#x}"
            )))
        }
    }
}

struct Socks5InboundPacketConn {
    socket: Arc<UdpSocket>,
    client_addr: Mutex<Option<SocketAddr>>,
}

#[async_trait]
impl PacketConn for Socks5InboundPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut buf = vec![0u8; 65535];
        let (n, src_sock) = self.socket.recv_from(&mut buf).await?;
        if n < 4 {
            return Err(NebulaError::Protocol(
                "truncated SOCKS5 UDP datagram".into(),
            ));
        }
        if buf[2] != 0x00 {
            return Err(NebulaError::Unsupported(
                "fragmented SOCKS5 UDP datagram".into(),
            ));
        }
        {
            let mut hint = self.client_addr.lock().await;
            if hint.is_none() || hint.is_some_and(|a| a.port() == 0) {
                *hint = Some(src_sock);
            }
        }
        let mut cursor = Cursor::new(&buf[3..n]);
        let dst = TargetAddr::decode_socks5(&mut cursor).await?;
        let pos = 3 + cursor.position() as usize;
        Ok(Packet {
            src: Some(TargetAddr::from_socket_addr(src_sock)),
            dst,
            payload: Bytes::copy_from_slice(&buf[pos..n]),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let client = self
            .client_addr
            .lock()
            .await
            .ok_or_else(|| NebulaError::Closed("unknown SOCKS5 UDP client address".into()))?;
        let mut out = BytesMut::with_capacity(packet.payload.len() + 32);
        out.put_slice(&[0x00, 0x00, 0x00]);
        let src_hdr = packet.src.unwrap_or(packet.dst);
        src_hdr.encode_socks5(&mut out)?;
        out.put_slice(&packet.payload);
        self.socket.send_to(&out, client).await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Standalone SOCKS5 inbound listener.
pub struct Socks5Inbound {
    tag: String,
    listen: SocketAddr,
    users: Vec<UserCredential>,
    udp: bool,
    handler: Arc<dyn SessionHandler>,
}

impl Socks5Inbound {
    /// Creates a new SOCKS5 inbound.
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

    /// Serves connections on an already-bound [`TcpListener`].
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
                        let _ = handle_socks5_stream(
                            Box::new(stream),
                            peer,
                            local_ip,
                            &tag,
                            &users,
                            udp,
                            handler,
                        )
                        .await;
                    });
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Inbound for Socks5Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "socks5"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        let listener = TcpListener::bind(self.listen).await?;
        self.serve(listener, cancel).await
    }
}
