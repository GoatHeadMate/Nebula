//! `sing-box` **UDP-over-TCP (UoT v2)** framing for stream-oriented outbounds
//! (such as AnyTLS and `sing-mux`).
//!
//! Wire format:
//! - Magic target host: `"sp.v2.udp-over-tcp.arpa"` (port `0`)
//! - Request header: `[is_connect: u8][socks5_addr(dst) or 0x00 if !is_connect]`
//! - Packet framing: `[socks5_addr(dst) if !is_connect][length: u16 BE][payload]`

use std::net::SocketAddr;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_core::{NebulaError, Packet, PacketConn, ProxyStream, Result, TargetAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

/// Magic destination hostname identifying a UoT v2 stream.
pub const UOT_V2_MAGIC_HOST: &str = "sp.v2.udp-over-tcp.arpa";

/// Client-side UoT v2 [`PacketConn`] layered over any reliable [`ProxyStream`].
pub struct UotPacketConn {
    reader: Mutex<tokio::io::ReadHalf<ProxyStream>>,
    writer: Mutex<tokio::io::WriteHalf<ProxyStream>>,
    is_connect: bool,
    connect_dst: TargetAddr,
}

impl UotPacketConn {
    /// Initializes a UoT v2 session by writing the request header over `stream`.
    pub async fn new_v2(
        mut stream: ProxyStream,
        initial_dst: &TargetAddr,
        is_connect: bool,
    ) -> Result<Self> {
        let mut hdr = BytesMut::new();
        hdr.put_u8(u8::from(is_connect));
        if is_connect {
            initial_dst.encode_socks5(&mut hdr)?;
        } else {
            // Empty address marker when per-packet addressing is used.
            hdr.put_u8(0x00);
        }
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        let (rd, wr) = tokio::io::split(stream);
        Ok(Self {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
            is_connect,
            connect_dst: initial_dst.clone(),
        })
    }

    /// Wraps an already-negotiated stream (e.g., `sing-mux` UDP stream) using UoT packet framing.
    pub fn wrap_established(stream: ProxyStream, dst: TargetAddr, is_connect: bool) -> Self {
        let (rd, wr) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
            is_connect,
            connect_dst: dst,
        }
    }
}

#[async_trait]
impl PacketConn for UotPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut rd = self.reader.lock().await;
        let addr = if self.is_connect {
            self.connect_dst.clone()
        } else {
            TargetAddr::decode_socks5(&mut *rd).await?
        };
        let mut len_buf = [0u8; 2];
        rd.read_exact(&mut len_buf).await?;
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            rd.read_exact(&mut payload).await?;
        }
        Ok(Packet {
            src: Some(addr.clone()),
            dst: addr,
            payload: Bytes::from(payload),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let mut buf = BytesMut::with_capacity(packet.payload.len() + 32);
        if !self.is_connect {
            packet.dst.encode_socks5(&mut buf)?;
        }
        let len = u16::try_from(packet.payload.len())
            .map_err(|_| NebulaError::Protocol("UoT v2 UDP payload exceeds 65535 bytes".into()))?;
        buf.put_u16(len);
        buf.put_slice(&packet.payload);

        let mut wr = self.writer.lock().await;
        wr.write_all(&buf).await?;
        wr.flush().await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        let mut wr = self.writer.lock().await;
        let _ = wr.shutdown().await;
        Ok(())
    }
}
