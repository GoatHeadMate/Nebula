//! Trojan outbound supporting TCP (`0x01`), UDP (`0x03`), TLS/WS/gRPC/HTTPUpgrade,
//! and `dialer_proxy` chaining.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::{TlsConfig, TransportConfig};
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::{Dialer, connect_stream};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// Trojan protocol outbound.
pub struct TrojanOutbound {
    tag: String,
    server: TargetAddr,
    password_hash: [u8; 56],
    tls: TlsConfig,
    transport: TransportConfig,
    udp: bool,
    dialer: Arc<dyn Dialer>,
}

impl TrojanOutbound {
    /// Creates a new Trojan outbound, precomputing the 56-byte lowercase hex `SHA224(password)`.
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        password: &str,
        tls: TlsConfig,
        transport: TransportConfig,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        let digest = Sha224::digest(password.as_bytes());
        let hex = data_encoding::HEXLOWER.encode(&digest);
        let mut password_hash = [0u8; 56];
        password_hash.copy_from_slice(hex.as_bytes());

        Self {
            tag: tag.into(),
            server,
            password_hash,
            tls,
            transport,
            udp,
            dialer,
        }
    }

    async fn open_request(
        &self,
        cmd: u8,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<ProxyStream> {
        let mut stream = connect_stream(
            self.dialer.as_ref(),
            &self.server,
            meta,
            &self.tls,
            &self.transport,
        )
        .await?;

        let mut head = BytesMut::with_capacity(128);
        head.put_slice(&self.password_hash);
        head.put_slice(b"\r\n");
        head.put_u8(cmd);
        dst.encode_socks5(&mut head)?;
        head.put_slice(b"\r\n");

        stream.write_all(&head).await?;
        stream.flush().await?;
        Ok(stream)
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "trojan"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.open_request(0x01, dst, meta).await
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on Trojan outbound".into(),
            ));
        }
        let stream = self.open_request(0x03, dst, meta).await?;
        let (rd, wr) = tokio::io::split(stream);
        Ok(Box::new(TrojanUdpPacketConn {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
        }))
    }
}

struct TrojanUdpPacketConn {
    reader: Mutex<tokio::io::ReadHalf<ProxyStream>>,
    writer: Mutex<tokio::io::WriteHalf<ProxyStream>>,
}

#[async_trait]
impl PacketConn for TrojanUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut s = self.reader.lock().await;
        let src = TargetAddr::decode_socks5(&mut *s).await?;
        let len = s.read_u16().await? as usize;
        let mut crlf = [0u8; 2];
        s.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(NebulaError::Protocol(
                "invalid Trojan UDP frame delimiter".into(),
            ));
        }
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await?;
        Ok(Packet {
            src: Some(src.clone()),
            dst: src,
            payload: Bytes::from(payload),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let len = u16::try_from(packet.payload.len())
            .map_err(|_| NebulaError::Protocol("Trojan UDP payload exceeds 65535 bytes".into()))?;
        let mut frame = BytesMut::with_capacity(64 + packet.payload.len());
        packet.dst.encode_socks5(&mut frame)?;
        frame.put_u16(len);
        frame.put_slice(b"\r\n");
        frame.put_slice(&packet.payload);

        let mut s = self.writer.lock().await;
        s.write_all(&frame).await?;
        s.flush().await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        let mut s = self.writer.lock().await;
        let _ = s.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nebula_core::Network;
    use nebula_transport::DirectDialer;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn trojan_tcp_udp_and_bad_password_rejection() {
        let expected_hash = data_encoding::HEXLOWER.encode(&Sha224::digest(b"secret-pw"));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hash_clone = expected_hash.clone();
        let srv = tokio::spawn(async move {
            // Handle 3 connections: TCP ok, UDP ok, bad password
            for _ in 0..3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut h = [0u8; 56];
                if s.read_exact(&mut h).await.is_err() {
                    continue;
                }
                let mut crlf = [0u8; 2];
                s.read_exact(&mut crlf).await.unwrap();
                if std::str::from_utf8(&h).unwrap() != hash_clone {
                    // Reject immediately by closing socket
                    let _ = s.shutdown().await;
                    continue;
                }
                let cmd = s.read_u8().await.unwrap();
                let _dst = TargetAddr::decode_socks5(&mut s).await.unwrap();
                s.read_exact(&mut crlf).await.unwrap();

                if cmd == 0x01 {
                    let mut buf = [0u8; 10];
                    s.read_exact(&mut buf).await.unwrap();
                    s.write_all(&buf).await.unwrap();
                    s.flush().await.unwrap();
                    let _ = s.shutdown().await;
                } else if cmd == 0x03 {
                    let udst = TargetAddr::decode_socks5(&mut s).await.unwrap();
                    let ulen = s.read_u16().await.unwrap() as usize;
                    s.read_exact(&mut crlf).await.unwrap();
                    let mut data = vec![0u8; ulen];
                    s.read_exact(&mut data).await.unwrap();

                    let mut out = BytesMut::new();
                    udst.encode_socks5(&mut out).unwrap();
                    out.put_u16(data.len() as u16);
                    out.put_slice(b"\r\n");
                    out.put_slice(&data);
                    s.write_all(&out).await.unwrap();
                    s.flush().await.unwrap();
                    let _ = s.shutdown().await;
                }
            }
        });

        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));
        let ob = TrojanOutbound::new(
            "trojan",
            TargetAddr::from_socket_addr(addr),
            "secret-pw",
            TlsConfig::default(),
            TransportConfig::Tcp,
            true,
            dialer.clone(),
        );
        let dst = TargetAddr::from_domain("example.com", 443);
        let meta = SessionMetadata::new(
            "t",
            "t",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        );

        // 1. TCP
        let mut s = ob.dial_tcp(&dst, &meta).await.unwrap();
        s.write_all(b"trojan-tcp").await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"trojan-tcp");
        drop(s);

        // 2. UDP
        let pc = ob.dial_udp(&dst, &meta).await.unwrap();
        pc.send_packet(Packet {
            src: None,
            dst: dst.clone(),
            payload: Bytes::from_static(b"trojan-udp"),
        })
        .await
        .unwrap();
        let pkt = pc.recv_packet().await.unwrap();
        assert_eq!(&pkt.payload[..], b"trojan-udp");
        drop(pc);

        // 3. Bad password rejected
        let bad_ob = TrojanOutbound::new(
            "bad",
            TargetAddr::from_socket_addr(addr),
            "wrong-pw",
            TlsConfig::default(),
            TransportConfig::Tcp,
            true,
            dialer,
        );
        let mut bad_s = bad_ob.dial_tcp(&dst, &meta).await.unwrap();
        let mut z = [0u8; 1];
        match bad_s.read(&mut z).await {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ),
                "unexpected error on bad password reject: {e}"
            ),
        }

        srv.await.unwrap();
    }
}
