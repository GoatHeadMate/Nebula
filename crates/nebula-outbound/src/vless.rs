//! VLESS v0 outbound supporting TCP (`0x01`), UDP (`0x02`), TLS, REALITY, WS/gRPC/HTTPUpgrade,
//! `dialer_proxy`, and `xtls-rprx-vision` flow control.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::{TlsConfig, TransportConfig};
use nebula_core::{
    Host, NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata,
    TargetAddr,
};
use nebula_transport::{Dialer, connect_stream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::vision::VisionStream;

/// VLESS outbound client.
pub struct VlessOutbound {
    tag: String,
    server: TargetAddr,
    uuid: [u8; 16],
    flow: Option<String>,
    tls: TlsConfig,
    transport: TransportConfig,
    udp: bool,
    dialer: Arc<dyn Dialer>,
}

impl VlessOutbound {
    /// Creates a new VLESS outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        uuid_str: &str,
        flow: Option<String>,
        tls: TlsConfig,
        transport: TransportConfig,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self> {
        let uuid = Uuid::parse_str(uuid_str.trim())
            .map_err(|e| NebulaError::Config(format!("invalid VLESS UUID '{uuid_str}': {e}")))?;
        Ok(Self {
            tag: tag.into(),
            server,
            uuid: *uuid.as_bytes(),
            flow,
            tls,
            transport,
            udp,
            dialer,
        })
    }

    fn build_request_header(&self, cmd: u8, dst: &TargetAddr) -> BytesMut {
        let addons = if let Some(flow) = &self.flow
            && !flow.is_empty()
            && cmd == 0x01
        {
            // Protobuf Addons { string Flow = 1; }
            let fb = flow.as_bytes();
            let mut a = Vec::with_capacity(2 + fb.len());
            a.push(0x0A);
            a.push(fb.len() as u8);
            a.extend_from_slice(fb);
            a
        } else {
            Vec::new()
        };

        let mut head = BytesMut::with_capacity(64 + addons.len());
        head.put_u8(0x00); // version
        head.put_slice(&self.uuid);
        head.put_u8(addons.len() as u8);
        head.put_slice(&addons);
        head.put_u8(cmd);
        head.put_u16(dst.port);
        match &dst.host {
            Host::Ip(IpAddr::V4(ip)) => {
                head.put_u8(0x01);
                head.put_slice(&ip.octets());
            }
            Host::Domain(dom) => {
                let b = dom.as_bytes();
                head.put_u8(0x02);
                head.put_u8(b.len() as u8);
                head.put_slice(b);
            }
            Host::Ip(IpAddr::V6(ip)) => {
                head.put_u8(0x03);
                head.put_slice(&ip.octets());
            }
        }
        head
    }

    async fn open_vless(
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
        let head = self.build_request_header(cmd, dst);
        stream.write_all(&head).await?;
        stream.flush().await?;
        Ok(stream)
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "vless"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let raw = self.open_vless(0x01, dst, meta).await?;
        let lazy = VlessClientStream::new(raw);
        if self.flow.as_deref() == Some("xtls-rprx-vision") {
            Ok(Box::new(VisionStream::new_client(lazy, self.uuid)))
        } else {
            Ok(Box::new(lazy))
        }
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on VLESS outbound".into(),
            ));
        }
        let raw = self.open_vless(0x02, dst, meta).await?;
        let (rd, wr) = tokio::io::split(VlessClientStream::new(raw));
        Ok(Box::new(VlessUdpPacketConn {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
            dst: dst.clone(),
        }))
    }
}

/// Strips the 2-byte (+ optional addons) VLESS response header lazily on first read.
struct VlessClientStream {
    inner: ProxyStream,
    resp_header_done: bool,
    header_buf: Vec<u8>,
    expected_addons: Option<usize>,
}

impl VlessClientStream {
    fn new(inner: ProxyStream) -> Self {
        Self {
            inner,
            resp_header_done: false,
            header_buf: Vec::with_capacity(2),
            expected_addons: None,
        }
    }
}

impl AsyncRead for VlessClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.resp_header_done {
            let need = match self.expected_addons {
                None => 2 - self.header_buf.len(),
                Some(n) => (2 + n) - self.header_buf.len(),
            };
            if need == 0 {
                if self.expected_addons.is_none() {
                    if self.header_buf[0] != 0x00 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid VLESS response version {}", self.header_buf[0]),
                        )));
                    }
                    let addons_len = self.header_buf[1] as usize;
                    self.expected_addons = Some(addons_len);
                    if addons_len == 0 {
                        self.resp_header_done = true;
                        break;
                    }
                    continue;
                } else {
                    self.resp_header_done = true;
                    break;
                }
            }

            let mut tmp = [0u8; 256];
            let read_len = need.min(tmp.len());
            let mut rbuf = ReadBuf::new(&mut tmp[..read_len]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let got = rbuf.filled();
                    if got.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF before VLESS response header",
                        )));
                    }
                    self.header_buf.extend_from_slice(got);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct VlessUdpPacketConn {
    reader: Mutex<tokio::io::ReadHalf<VlessClientStream>>,
    writer: Mutex<tokio::io::WriteHalf<VlessClientStream>>,
    dst: TargetAddr,
}

#[async_trait]
impl PacketConn for VlessUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut s = self.reader.lock().await;
        let len = s.read_u16().await? as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await?;
        Ok(Packet {
            src: Some(self.dst.clone()),
            dst: self.dst.clone(),
            payload: Bytes::from(payload),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let len = u16::try_from(packet.payload.len())
            .map_err(|_| NebulaError::Protocol("VLESS UDP payload exceeds 65535 bytes".into()))?;
        let mut s = self.writer.lock().await;
        s.write_all(&len.to_be_bytes()).await?;
        s.write_all(&packet.payload).await?;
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

    use base64::Engine;
    use nebula_config::RealityConfig;
    use nebula_core::Network;
    use nebula_transport::{DirectDialer, RealityServerConfig, accept_reality};
    use tokio::net::TcpListener;
    use x25519_dalek::{PublicKey, StaticSecret};

    use super::*;

    async fn read_vless_req_header<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> ([u8; 16], u8) {
        let ver = s.read_u8().await.unwrap();
        assert_eq!(ver, 0x00);
        let mut uuid = [0u8; 16];
        s.read_exact(&mut uuid).await.unwrap();
        let addons_len = s.read_u8().await.unwrap() as usize;
        let mut addons = vec![0u8; addons_len];
        s.read_exact(&mut addons).await.unwrap();
        let cmd = s.read_u8().await.unwrap();
        let _port = s.read_u16().await.unwrap();
        let atyp = s.read_u8().await.unwrap();
        match atyp {
            0x01 => {
                let mut ip = [0u8; 4];
                s.read_exact(&mut ip).await.unwrap();
            }
            0x02 => {
                let dlen = s.read_u8().await.unwrap() as usize;
                let mut d = vec![0u8; dlen];
                s.read_exact(&mut d).await.unwrap();
            }
            0x03 => {
                let mut ip = [0u8; 16];
                s.read_exact(&mut ip).await.unwrap();
            }
            _ => panic!("bad atyp"),
        }
        s.write_all(&[0x00, 0x00]).await.unwrap();
        s.flush().await.unwrap();
        (uuid, cmd)
    }

    #[tokio::test]
    async fn vless_reality_tcp_and_udp_and_vision_direct_transition() {
        let uuid_str = "11111111-2222-4333-8444-555555555555";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let srv_priv = [9u8; 32];
        let srv_pub = PublicKey::from(&StaticSecret::from(srv_priv));
        let reality_srv = RealityServerConfig {
            private_key: srv_priv,
            short_ids: vec![vec![0xAB, 0xCD, 0xEF, 0x01]],
            max_time_diff_secs: 120,
        };
        let tls_cfg = TlsConfig {
            enabled: true,
            server_name: Some("cdn.example.com".into()),
            reality: Some(RealityConfig {
                public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(srv_pub.to_bytes()),
                short_id: "abcdef01".into(),
            }),
            ..TlsConfig::default()
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            // 1. VLESS+REALITY TCP
            let (tcp1, _) = listener.accept().await.unwrap();
            let mut rs1 = accept_reality(Box::new(tcp1), &reality_srv).await.unwrap();
            let (u, cmd) = read_vless_req_header(&mut rs1).await;
            assert_eq!(u, uuid_bytes);
            assert_eq!(cmd, 0x01);
            let mut buf = [0u8; 13];
            rs1.read_exact(&mut buf).await.unwrap();
            rs1.write_all(&buf).await.unwrap();
            rs1.flush().await.unwrap();

            // 2. VLESS+REALITY UDP
            let (tcp2, _) = listener.accept().await.unwrap();
            let mut rs2 = accept_reality(Box::new(tcp2), &reality_srv).await.unwrap();
            let (_u2, cmd2) = read_vless_req_header(&mut rs2).await;
            assert_eq!(cmd2, 0x02);
            let ulen = rs2.read_u16().await.unwrap() as usize;
            let mut udata = vec![0u8; ulen];
            rs2.read_exact(&mut udata).await.unwrap();
            rs2.write_all(&(udata.len() as u16).to_be_bytes())
                .await
                .unwrap();
            rs2.write_all(&udata).await.unwrap();
            rs2.flush().await.unwrap();
        });

        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));
        let ob = VlessOutbound::new(
            "vless-reality",
            TargetAddr::from_socket_addr(addr),
            uuid_str,
            None,
            tls_cfg,
            TransportConfig::Tcp,
            true,
            dialer,
        )
        .unwrap();
        let dst = TargetAddr::from_domain("example.com", 443);
        let meta = SessionMetadata::new(
            "t",
            "t",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        );

        let mut s = ob.dial_tcp(&dst, &meta).await.unwrap();
        s.write_all(b"vless-reality").await.unwrap();
        let mut echoed = [0u8; 13];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"vless-reality");
        drop(s);

        let pc = ob.dial_udp(&dst, &meta).await.unwrap();
        pc.send_packet(Packet {
            src: None,
            dst: dst.clone(),
            payload: Bytes::from_static(b"vless-udp-ok"),
        })
        .await
        .unwrap();
        let pkt = pc.recv_packet().await.unwrap();
        assert_eq!(&pkt.payload[..], b"vless-udp-ok");
        srv.await.unwrap();

        // 3. Direct unit check of VisionStream padded -> Direct transition on TLS AppData
        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let mut vs = VisionStream::new_client(c_io, uuid_bytes);
        assert!(!vs.is_write_direct());
        let tls_app = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
        vs.write_all(&tls_app).await.unwrap();
        vs.flush().await.unwrap();
        assert!(
            vs.is_write_direct(),
            "Vision must transition to Direct on TLS 1.3 AppData"
        );

        let mut r_uuid = [0u8; 16];
        s_io.read_exact(&mut r_uuid).await.unwrap();
        assert_eq!(r_uuid, uuid_bytes);
        let mut hdr = [0u8; 5];
        s_io.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x02); // CMD_DIRECT
        assert_eq!(u16::from_be_bytes([hdr[1], hdr[2]]), tls_app.len() as u16);
    }
}
