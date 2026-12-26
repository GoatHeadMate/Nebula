//! SOCKS5 (RFC 1928 + RFC 1929) inbound listener with TCP CONNECT and UDP ASSOCIATE.

use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use nebula_config::UserCredential;
use nebula_core::{
    AsyncStream, Inbound, NebulaError, Network, Packet, PacketConn, ProxyStream, Result,
    SessionMetadata, TargetAddr,
};
use nebula_transport::PrefixedStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;

/// Handles a single accepted SOCKS5 client stream.
pub async fn handle_socks5_stream(
    stream: ProxyStream,
    peer: SocketAddr,
    local_ip: std::net::IpAddr,
    tag: &str,
    users: &[UserCredential],
    udp_enabled: bool,
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    handle_socks5_stream_with_buf(
        stream,
        BytesMut::new(),
        peer,
        local_ip,
        Arc::from(tag),
        users,
        udp_enabled,
        handler,
    )
    .await
}

async fn read_exact_prefixed<S: AsyncStream>(
    initial: &mut BytesMut,
    stream: &mut S,
    dst: &mut [u8],
) -> Result<()> {
    let mut off = 0;
    if !initial.is_empty() {
        let take = initial.len().min(dst.len());
        dst[..take].copy_from_slice(&initial[..take]);
        initial.advance(take);
        off = take;
    }
    if off < dst.len() {
        stream.read_exact(&mut dst[off..]).await?;
    }
    Ok(())
}

async fn read_u8_prefixed<S: AsyncStream>(initial: &mut BytesMut, stream: &mut S) -> Result<u8> {
    let mut b = [0u8; 1];
    read_exact_prefixed(initial, stream, &mut b).await?;
    Ok(b[0])
}

async fn decode_target_prefixed<S: AsyncStream>(
    initial: &mut BytesMut,
    stream: &mut S,
) -> Result<TargetAddr> {
    let atyp = read_u8_prefixed(initial, stream).await?;
    match atyp {
        0x01 => {
            let mut raw = [0u8; 6];
            read_exact_prefixed(initial, stream, &mut raw).await?;
            let ip = std::net::Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]);
            let port = u16::from_be_bytes([raw[4], raw[5]]);
            Ok(TargetAddr::from_socket_addr(SocketAddr::new(
                std::net::IpAddr::V4(ip),
                port,
            )))
        }
        0x03 => {
            let len = read_u8_prefixed(initial, stream).await? as usize;
            let mut buf = [0u8; 257];
            read_exact_prefixed(initial, stream, &mut buf[..len + 2]).await?;
            let domain = std::str::from_utf8(&buf[..len])
                .map_err(|_| NebulaError::Protocol("invalid UTF-8 domain in SOCKS5".into()))?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(TargetAddr::from_domain(domain, port))
        }
        0x04 => {
            let mut raw = [0u8; 18];
            read_exact_prefixed(initial, stream, &mut raw).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw[..16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([raw[16], raw[17]]);
            Ok(TargetAddr::from_socket_addr(SocketAddr::new(
                std::net::IpAddr::V6(ip),
                port,
            )))
        }
        other => Err(NebulaError::Protocol(format!(
            "unsupported SOCKS5 ATYP {other:#x}"
        ))),
    }
}

/// Native `TcpStream` fast path for SOCKS5 avoiding `Box<dyn AsyncStream>` when no pipelined bytes remain.
#[allow(clippy::too_many_arguments)]
pub async fn handle_socks5_tcp_with_buf(
    mut stream: tokio::net::TcpStream,
    mut initial: BytesMut,
    peer: SocketAddr,
    local_ip: std::net::IpAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    udp_enabled: bool,
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    let (cmd, dst) = tokio::time::timeout(Duration::from_secs(10), async {
        let mut header = [0u8; 2];
        read_exact_prefixed(&mut initial, &mut stream, &mut header).await?;
        if header[0] != 0x05 {
            return Err(NebulaError::Protocol(format!(
                "expected SOCKS5 version 5, got {}",
                header[0]
            )));
        }
        let nmethods = header[1] as usize;
        let mut methods = [0u8; 255];
        read_exact_prefixed(&mut initial, &mut stream, &mut methods[..nmethods]).await?;
        let methods = &methods[..nmethods];
        if !users.is_empty() {
            if !methods.contains(&0x02) {
                stream.write_all(&[0x05, 0xFF]).await?;
                return Err(NebulaError::Auth(
                    "SOCKS5 client lacks username/password auth".into(),
                ));
            }
            stream.write_all(&[0x05, 0x02]).await?;
            stream.flush().await?;

            let auth_ver = read_u8_prefixed(&mut initial, &mut stream).await?;
            if auth_ver != 0x01 {
                return Err(NebulaError::Auth(
                    "invalid SOCKS5 auth subnegotiation version".into(),
                ));
            }
            let ulen = read_u8_prefixed(&mut initial, &mut stream).await? as usize;
            let mut user_bytes = [0u8; 255];
            read_exact_prefixed(&mut initial, &mut stream, &mut user_bytes[..ulen]).await?;
            let plen = read_u8_prefixed(&mut initial, &mut stream).await? as usize;
            let mut pass_bytes = [0u8; 255];
            read_exact_prefixed(&mut initial, &mut stream, &mut pass_bytes[..plen]).await?;

            let username = std::str::from_utf8(&user_bytes[..ulen]).unwrap_or("");
            let password = std::str::from_utf8(&pass_bytes[..plen]).unwrap_or("");
            let ok = users
                .iter()
                .any(|u| u.username == username && u.password == password);
            if !ok {
                stream.write_all(&[0x01, 0x01]).await?;
                stream.flush().await?;
                return Err(NebulaError::Auth("SOCKS5 authentication failed".into()));
            }
            stream.write_all(&[0x01, 0x00]).await?;
            stream.flush().await?;
        } else {
            if !methods.contains(&0x00) {
                stream.write_all(&[0x05, 0xFF]).await?;
                stream.flush().await?;
                return Err(NebulaError::Auth("no acceptable SOCKS5 auth method".into()));
            }
            stream.write_all(&[0x05, 0x00]).await?;
            stream.flush().await?;
        }

        let mut req_head = [0u8; 3];
        read_exact_prefixed(&mut initial, &mut stream, &mut req_head).await?;
        if req_head[0] != 0x05 {
            return Err(NebulaError::Protocol(
                "invalid SOCKS5 request version".into(),
            ));
        }
        let dst = decode_target_prefixed(&mut initial, &mut stream).await?;
        Ok((req_head[1], dst))
    })
    .await
    .map_err(|_| NebulaError::Timeout("SOCKS5 handshake timeout".into()))??;
    if cmd == 0x01 {
        let mut reply = BytesMut::with_capacity(32);
        reply.put_slice(&[0x05, 0x00, 0x00]);
        TargetAddr::from_socket_addr(SocketAddr::new(local_ip, 0)).encode_socks5(&mut reply)?;
        stream.write_all(&reply).await?;
        stream.flush().await?;

        let meta = SessionMetadata::new(tag, "socks5", Network::Tcp, peer, dst);
        if initial.is_empty() {
            drop(initial);
            drop(reply);
            return handler.handle_tcp_native(stream, meta).await;
        }
        let wrapped: ProxyStream = Box::new(PrefixedStream::new(Box::new(stream), initial));
        return handler.handle_tcp(wrapped, meta).await;
    }
    if cmd == 0x03 && udp_enabled {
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
        let udp_cancel = tokio_util::sync::CancellationToken::new();
        let pc: Box<dyn PacketConn> = Box::new(Socks5InboundPacketConn {
            socket: udp_sock,
            client_addr: Mutex::new(client_hint),
            cancel: udp_cancel.clone(),
        });
        let meta = SessionMetadata::new(tag, "socks5", Network::Udp, peer, dst);
        let mut handle_fut = std::pin::pin!(handler.handle_udp(pc, meta));
        let mut ctrl_buf = [0u8; 16];
        let udp_res = tokio::select! {
            r = &mut handle_fut => r,
            _ = async {
                loop {
                    match stream.read(&mut ctrl_buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
            } => {
                udp_cancel.cancel();
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle_fut).await;
                Ok(())
            }
        };
        return udp_res;
    }
    stream
        .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Err(NebulaError::Unsupported(format!(
        "unsupported SOCKS5 CMD {cmd:#x}"
    )))
}

/// Handles a SOCKS5 client stream starting from any pre-read bytes in `initial`,
/// passing the bare underlying stream downstream when no pipelined payload remains.
#[allow(clippy::too_many_arguments)]
pub async fn handle_socks5_stream_with_buf<S: AsyncStream>(
    mut stream: S,
    mut initial: BytesMut,
    peer: SocketAddr,
    local_ip: std::net::IpAddr,
    tag: Arc<str>,
    users: &[UserCredential],
    udp_enabled: bool,
    handler: Arc<dyn SessionHandler>,
) -> Result<()> {
    let mut header = [0u8; 2];
    read_exact_prefixed(&mut initial, &mut stream, &mut header).await?;
    if header[0] != 0x05 {
        return Err(NebulaError::Protocol(format!(
            "expected SOCKS5 version 5, got {}",
            header[0]
        )));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    read_exact_prefixed(&mut initial, &mut stream, &mut methods).await?;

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

        let auth_ver = read_u8_prefixed(&mut initial, &mut stream).await?;
        if auth_ver != 0x01 {
            return Err(NebulaError::Auth(
                "invalid SOCKS5 auth subnegotiation version".into(),
            ));
        }
        let ulen = read_u8_prefixed(&mut initial, &mut stream).await? as usize;
        let mut user_bytes = vec![0u8; ulen];
        read_exact_prefixed(&mut initial, &mut stream, &mut user_bytes).await?;
        let plen = read_u8_prefixed(&mut initial, &mut stream).await? as usize;
        let mut pass_bytes = vec![0u8; plen];
        read_exact_prefixed(&mut initial, &mut stream, &mut pass_bytes).await?;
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
    read_exact_prefixed(&mut initial, &mut stream, &mut req_head).await?;
    if req_head[0] != 0x05 {
        return Err(NebulaError::Protocol(
            "invalid SOCKS5 request version".into(),
        ));
    }
    let cmd = req_head[1];
    let dst = decode_target_prefixed(&mut initial, &mut stream).await?;

    match cmd {
        0x01 => {
            // CONNECT
            let mut reply = BytesMut::with_capacity(32);
            reply.put_slice(&[0x05, 0x00, 0x00]);
            TargetAddr::from_socket_addr(SocketAddr::new(local_ip, 0)).encode_socks5(&mut reply)?;
            stream.write_all(&reply).await?;
            stream.flush().await?;

            let wrapped: ProxyStream = if initial.is_empty() {
                Box::new(stream)
            } else {
                Box::new(PrefixedStream::new(Box::new(stream), initial))
            };
            let meta = SessionMetadata::new(tag, "socks5", Network::Tcp, peer, dst);
            handler.handle_tcp(wrapped, meta).await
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
            let udp_cancel = tokio_util::sync::CancellationToken::new();
            let client_pc = Box::new(Socks5InboundPacketConn {
                socket: udp_sock,
                client_addr: Mutex::new(client_hint),
                cancel: udp_cancel.clone(),
            });
            let meta = SessionMetadata::new(tag, "socks5", Network::Udp, peer, dst);
            let mut relay_task = tokio::spawn(async move {
                let _ = handler.handle_udp(client_pc, meta).await;
            });

            // Keep UDP association alive until either TCP control closes or relay finishes.
            let mut drain = [0u8; 64];
            tokio::select! {
                _ = &mut relay_task => {}
                _ = async {
                    loop {
                        match stream.read(&mut drain).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                } => {
                    udp_cancel.cancel();
                    let _ = tokio::time::timeout(Duration::from_secs(2), relay_task).await;
                }
            }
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
    cancel: tokio_util::sync::CancellationToken,
}

#[async_trait]
impl PacketConn for Socks5InboundPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => {
                    return Err(NebulaError::Closed("SOCKS5 UDP association closed".into()));
                }
                res = self.socket.readable() => {
                    res?;
                }
            }
            // Checkout 64 KiB pooled buffer only when data is actually ready (0 bytes held while idle).
            let mut buf = nebula_core::UdpBufPool::global().checkout();
            let (n, src_sock) = match self.socket.try_recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            };
            if n < 4 || buf[2] != 0x00 {
                continue;
            }
            {
                let mut hint = self.client_addr.lock().await;
                if hint.is_none() || hint.is_some_and(|a| a.port() == 0) {
                    *hint = Some(src_sock);
                } else if hint.is_some_and(|a| a != src_sock) {
                    continue;
                }
            }
            let mut cursor = Cursor::new(&buf[3..n]);
            let Ok(dst) = TargetAddr::decode_socks5(&mut cursor).await else {
                continue;
            };
            let pos = 3 + cursor.position() as usize;
            return Ok(Packet {
                src: Some(TargetAddr::from_socket_addr(src_sock)),
                dst,
                payload: Bytes::copy_from_slice(&buf[pos..n]),
            });
        }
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
        self.cancel.cancel();
        Ok(())
    }
}

/// Standalone SOCKS5 inbound listener.
pub struct Socks5Inbound {
    tag: Arc<str>,
    listen: SocketAddr,
    users: Arc<[UserCredential]>,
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
            tag: Arc::from(tag),
            listen,
            users: Arc::from(users),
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
                    let Ok((stream, peer)) = res else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let tag = Arc::clone(&self.tag);
                    let users = Arc::clone(&self.users);
                    let udp = self.udp;
                    let handler = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let _ = handle_socks5_tcp_with_buf(
                            stream,
                            BytesMut::new(),
                            peer,
                            local_ip,
                            tag,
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
