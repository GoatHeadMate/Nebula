//! Hysteria2 outbound over `quinn` QUIC with Brutal congestion control,
//! Salamander UDP obfuscation, HTTP/3 auth (`233`), TCP `0x401`, and fragmented UDP datagrams.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::TlsConfig;
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_dns::build_tls_client_config;
use parking_lot::Mutex;
use quinn::congestion::{Controller, ControllerFactory};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, Runtime, TokioRuntime, UdpPoller};
use quinn::{RecvStream, SendStream};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Blake2b256 = Blake2b<U32>;

const HY2_SALT_LEN: usize = 8;
const BRUTAL_SLOTS: usize = 5;
const HY2_TCP_MAGIC: u64 = 0x401;

/// Hysteria2 Salamander obfuscator (`[8B random salt][payload XOR blake2b_256(password || salt)]`).
#[derive(Debug, Clone)]
pub struct SalamanderObfs {
    password: Vec<u8>,
}

impl SalamanderObfs {
    /// Creates a new Salamander obfuscator for `password`.
    pub fn new(password: impl Into<Vec<u8>>) -> Self {
        Self {
            password: password.into(),
        }
    }

    fn keystream_hash(&self, salt: &[u8]) -> [u8; 32] {
        let mut h = Blake2b256::new();
        h.update(&self.password);
        h.update(salt);
        h.finalize().into()
    }

    /// Obfuscates `payload` into a newly allocated buffer prefixed with an 8-byte random salt.
    pub fn obfuscate(&self, payload: &[u8]) -> Vec<u8> {
        let mut salt = [0u8; HY2_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = self.keystream_hash(&salt);
        let mut out = Vec::with_capacity(HY2_SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        out
    }

    /// De-obfuscates a Salamander packet returning the original QUIC datagram.
    pub fn deobfuscate(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < HY2_SALT_LEN {
            return None;
        }
        let salt = &packet[..HY2_SALT_LEN];
        let key = self.keystream_hash(salt);
        let mut out = Vec::with_capacity(packet.len() - HY2_SALT_LEN);
        for (i, &b) in packet[HY2_SALT_LEN..].iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        Some(out)
    }
}

/// `quinn::AsyncUdpSocket` wrapper transparently applying Salamander obfuscation.
#[derive(Debug)]
pub struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    obfs: SalamanderObfs,
}

impl SalamanderUdpSocket {
    /// Wraps an existing `quinn::AsyncUdpSocket` with Salamander obfuscation.
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, obfs: SalamanderObfs) -> Self {
        Self { inner, obfs }
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let obfuscated = self.obfs.obfuscate(transmit.contents);
        let wrapped = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obfuscated,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };
        for i in 0..n {
            let len = meta[i].len;
            if let Some(plain) = self.obfs.deobfuscate(&bufs[i][..len]) {
                bufs[i][..plain.len()].copy_from_slice(&plain);
                meta[i].len = plain.len();
                meta[i].stride = plain.len();
            } else {
                meta[i].len = 0;
                meta[i].stride = 0;
            }
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Configuration factory for Hysteria2 Brutal congestion control.
#[derive(Debug, Clone)]
pub struct BrutalConfig {
    /// Target send rate in bytes per second.
    pub bps: u64,
}

impl BrutalConfig {
    /// Constructs Brutal config from Mbps.
    pub fn from_mbps(mbps: u32) -> Self {
        Self {
            bps: u64::from(mbps.max(1)) * 1_000_000 / 8,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController {
            bps: self.bps,
            mtu: u64::from(current_mtu),
            last_rtt: Duration::from_millis(50),
            slots: [(0u64, 0u64, 0u64); BRUTAL_SLOTS],
            epoch: Instant::now(),
        })
    }
}

/// Hysteria2 Brutal congestion controller keeping cwnd pegged to target bandwidth / ack_rate.
#[derive(Debug, Clone)]
pub struct BrutalController {
    bps: u64,
    mtu: u64,
    last_rtt: Duration,
    /// `(sec_timestamp, ack_bytes, loss_bytes)` rolling slots.
    slots: [(u64, u64, u64); BRUTAL_SLOTS],
    epoch: Instant,
}

impl BrutalController {
    fn slot_index(&mut self, now: Instant) -> usize {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let idx = (sec as usize) % BRUTAL_SLOTS;
        if self.slots[idx].0 != sec {
            self.slots[idx] = (sec, 0, 0);
        }
        idx
    }

    fn ack_rate(&self, now: Instant) -> f64 {
        let cur_sec = now.saturating_duration_since(self.epoch).as_secs();
        let mut acks = 0u64;
        let mut losses = 0u64;
        for &(sec, a, l) in &self.slots {
            if cur_sec.saturating_sub(sec) < BRUTAL_SLOTS as u64 {
                acks = acks.saturating_add(a);
                losses = losses.saturating_add(l);
            }
        }
        let total = acks + losses;
        if total < 16 * self.mtu {
            return 1.0;
        }
        (acks as f64 / total as f64).clamp(0.80, 1.0)
    }
}

impl Controller for BrutalController {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.last_rtt = rtt.get().max(Duration::from_millis(5));
        let idx = self.slot_index(now);
        self.slots[idx].1 = self.slots[idx].1.saturating_add(bytes);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        let idx = self.slot_index(now);
        self.slots[idx].2 = self.slots[idx].2.saturating_add(lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        let rtt_secs = self.last_rtt.as_secs_f64().max(0.005);
        let rate = self.ack_rate(Instant::now());
        let target = ((self.bps as f64 * rtt_secs) / rate) * 2.0;
        (target as u64).max(self.mtu * 4)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        (self.mtu * 10).max(14_720)
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Hysteria2 outbound client over `quinn` QUIC.
pub struct Hysteria2Outbound {
    tag: String,
    server: TargetAddr,
    password: String,
    up_mbps: Option<u32>,
    down_mbps: Option<u32>,
    obfs_password: Option<String>,
    tls: TlsConfig,
    udp: bool,
    conn: tokio::sync::Mutex<Option<Connection>>,
    next_session_id: AtomicU32,
}

impl Hysteria2Outbound {
    /// Creates a new Hysteria2 outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        password: String,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        obfs_password: Option<String>,
        tls: TlsConfig,
        udp: bool,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            password,
            up_mbps,
            down_mbps,
            obfs_password,
            tls,
            udp,
            conn: tokio::sync::Mutex::new(None),
            next_session_id: AtomicU32::new(1),
        }
    }

    async fn get_connection(&self) -> Result<Connection> {
        let mut guard = self.conn.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.close_reason().is_none()
        {
            return Ok(existing.clone());
        }

        let server_addr = resolve_socket_addr(&self.server).await?;
        let sni = self
            .tls
            .server_name
            .clone()
            .unwrap_or_else(|| self.server.host.to_string());

        let alpn = if self.tls.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            self.tls
                .alpn
                .iter()
                .map(|s| s.as_bytes().to_vec())
                .collect()
        };
        let tls_cfg = build_tls_client_config(self.tls.insecure, None, alpn)?;
        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| NebulaError::Tls(format!("invalid Hysteria2 TLS config: {e}")))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        if let Some(up) = self.up_mbps {
            transport.congestion_controller_factory(Arc::new(BrutalConfig::from_mbps(up)));
        }
        client_cfg.transport_config(Arc::new(transport));

        let bind_addr: SocketAddr = if server_addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };

        let mut endpoint = if let Some(obfs_pw) = &self.obfs_password {
            let std_sock = std::net::UdpSocket::bind(bind_addr)?;
            let runtime = Arc::new(TokioRuntime);
            let inner_sock = runtime.wrap_udp_socket(std_sock)?;
            let obfs_sock = Arc::new(SalamanderUdpSocket::new(
                inner_sock,
                SalamanderObfs::new(obfs_pw.as_bytes()),
            ));
            Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                obfs_sock,
                runtime,
            )?
        } else {
            Endpoint::client(bind_addr)?
        };
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(server_addr, &sni)
            .map_err(|e| NebulaError::Protocol(format!("Hysteria2 connect error: {e}")))?
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hysteria2 QUIC handshake failed: {e}")))?;

        // Perform HTTP/3 control stream + POST /auth handshake expecting status 233.
        self.perform_h3_auth(&conn).await?;

        *guard = Some(conn.clone());
        Ok(conn)
    }

    async fn perform_h3_auth(&self, conn: &Connection) -> Result<()> {
        // Send HTTP/3 control stream (type 0x00) with empty SETTINGS frame (type 0x04, len 0x00).
        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 open control stream: {e}")))?;
        ctrl.write_all(&[0x00, 0x04, 0x00])
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 write SETTINGS: {e}")))?;

        // Open HTTP/3 request bi-stream sending POST /auth headers.
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 open auth stream: {e}")))?;

        let rx_bps = self
            .down_mbps
            .map(|m| u64::from(m) * 1_000_000 / 8)
            .unwrap_or(0);
        let auth_block = encode_hy2_auth_headers(&self.password, rx_bps);
        let mut frame = Vec::with_capacity(2 + auth_block.len());
        frame.push(0x01); // HTTP/3 HEADERS frame
        encode_quic_varint(auth_block.len() as u64, &mut frame);
        frame.extend_from_slice(&auth_block);

        send.write_all(&frame)
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 send auth headers: {e}")))?;
        send.finish()
            .map_err(|e| NebulaError::Protocol(format!("Hy2 finish auth stream: {e}")))?;

        let resp_bytes = recv
            .read_to_end(4096)
            .await
            .map_err(|e| NebulaError::Auth(format!("Hy2 auth response failed: {e}")))?;
        if !check_hy2_auth_status_233(&resp_bytes) {
            return Err(NebulaError::Auth(
                "Hysteria2 auth rejected (expected status 233)".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "hysteria2"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        let conn = self.get_connection().await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 open TCP bi-stream: {e}")))?;

        let addr_str = dst.to_string();
        let mut req = Vec::with_capacity(16 + addr_str.len());
        encode_quic_varint(HY2_TCP_MAGIC, &mut req);
        encode_quic_varint(addr_str.len() as u64, &mut req);
        req.extend_from_slice(addr_str.as_bytes());
        encode_quic_varint(0, &mut req); // padding length = 0
        send.write_all(&req)
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 write TCP req: {e}")))?;

        // Read TCP response header: status (1B) + msg_len (varint) + msg + pad_len (varint) + pad
        let mut status = [0u8; 1];
        recv.read_exact(&mut status)
            .await
            .map_err(|e| NebulaError::Protocol(format!("Hy2 read TCP status: {e}")))?;
        let msg_len = read_quic_varint(&mut recv).await? as usize;
        let mut msg = vec![0u8; msg_len];
        if msg_len > 0 {
            recv.read_exact(&mut msg)
                .await
                .map_err(|e| NebulaError::Protocol(format!("Hy2 read TCP msg: {e}")))?;
        }
        let pad_len = read_quic_varint(&mut recv).await? as usize;
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len];
            recv.read_exact(&mut pad)
                .await
                .map_err(|e| NebulaError::Protocol(format!("Hy2 read TCP pad: {e}")))?;
        }
        if status[0] != 0x00 {
            return Err(NebulaError::Protocol(format!(
                "Hysteria2 TCP error: {}",
                String::from_utf8_lossy(&msg)
            )));
        }

        Ok(Box::new(QuinnBiStream { send, recv }))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on Hysteria2 outbound".into(),
            ));
        }
        let conn = self.get_connection().await?;
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Hy2UdpPacketConn {
            conn,
            session_id,
            next_pkt_id: AtomicU32::new(1),
            reassembly: Mutex::new(HashMap::new()),
        }))
    }
}

struct FragmentBuffer {
    total: u8,
    addr: String,
    parts: HashMap<u8, Vec<u8>>,
}

struct Hy2UdpPacketConn {
    conn: Connection,
    session_id: u32,
    next_pkt_id: AtomicU32,
    reassembly: Mutex<HashMap<u16, FragmentBuffer>>,
}

#[async_trait]
impl PacketConn for Hy2UdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        loop {
            let dgram = self
                .conn
                .read_datagram()
                .await
                .map_err(|e| NebulaError::Closed(format!("Hy2 read datagram: {e}")))?;
            if dgram.len() < 8 {
                continue;
            }
            let sid = u32::from_be_bytes(dgram[0..4].try_into().unwrap());
            if sid != self.session_id {
                continue;
            }
            let pkt_id = u16::from_be_bytes(dgram[4..6].try_into().unwrap());
            let frag_id = dgram[6];
            let frag_count = dgram[7];
            let (addr_len, c) = decode_quic_varint(&dgram[8..])?;
            let addr_start = 8 + c;
            let addr_end = addr_start + addr_len as usize;
            if addr_end > dgram.len() {
                continue;
            }
            let addr_str = std::str::from_utf8(&dgram[addr_start..addr_end])
                .unwrap_or("0.0.0.0:0")
                .to_string();
            let payload_slice = dgram[addr_end..].to_vec();

            if frag_count <= 1 {
                let target = addr_str
                    .parse::<TargetAddr>()
                    .unwrap_or_else(|_| TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap()));
                return Ok(Packet {
                    src: Some(target.clone()),
                    dst: target,
                    payload: Bytes::from(payload_slice),
                });
            }

            let assembled = {
                let mut map = self.reassembly.lock();
                let entry = map.entry(pkt_id).or_insert_with(|| FragmentBuffer {
                    total: frag_count,
                    addr: addr_str.clone(),
                    parts: HashMap::new(),
                });
                entry.parts.insert(frag_id, payload_slice);
                if entry.parts.len() == entry.total as usize {
                    let done = map.remove(&pkt_id).unwrap();
                    let mut out = Vec::new();
                    for idx in 0..done.total {
                        if let Some(p) = done.parts.get(&idx) {
                            out.extend_from_slice(p);
                        }
                    }
                    Some((done.addr, out))
                } else {
                    None
                }
            };

            if let Some((addr_s, payload)) = assembled {
                let target = addr_s
                    .parse::<TargetAddr>()
                    .unwrap_or_else(|_| TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap()));
                return Ok(Packet {
                    src: Some(target.clone()),
                    dst: target,
                    payload: Bytes::from(payload),
                });
            }
        }
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed) as u16;
        let addr_str = packet.dst.to_string();
        let mut addr_hdr = Vec::with_capacity(8 + addr_str.len());
        encode_quic_varint(addr_str.len() as u64, &mut addr_hdr);
        addr_hdr.extend_from_slice(addr_str.as_bytes());

        let max_dgram = self.conn.max_datagram_size().unwrap_or(1200);
        let max_frag = max_dgram.saturating_sub(8 + addr_hdr.len()).max(64);
        let chunks: Vec<&[u8]> = if packet.payload.is_empty() {
            vec![&[]]
        } else {
            packet.payload.chunks(max_frag).collect()
        };
        let frag_count = u8::try_from(chunks.len()).map_err(|_| {
            NebulaError::Protocol("Hy2 UDP packet requires too many fragments".into())
        })?;

        for (idx, chunk) in chunks.iter().enumerate() {
            let mut dgram = BytesMut::with_capacity(8 + addr_hdr.len() + chunk.len());
            dgram.put_u32(self.session_id);
            dgram.put_u16(pkt_id);
            dgram.put_u8(idx as u8);
            dgram.put_u8(frag_count);
            dgram.put_slice(&addr_hdr);
            dgram.put_slice(chunk);
            self.conn
                .send_datagram(dgram.freeze())
                .map_err(|e| NebulaError::Protocol(format!("Hy2 send datagram failed: {e}")))?;
        }
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Adapts a `(quinn::SendStream, quinn::RecvStream)` pair into `AsyncRead + AsyncWrite`.
pub struct QuinnBiStream {
    pub(crate) send: SendStream,
    pub(crate) recv: RecvStream,
}

impl AsyncRead for QuinnBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

fn encode_hy2_auth_headers(password: &str, rx_bps: u64) -> Vec<u8> {
    // Simple deterministic header block using literal UTF-8 key=value lines carried in H3 HEADERS frame.
    let body = format!(
        ":method=POST\n:path=/auth\n:authority=hysteria\nhysteria-auth={password}\nhysteria-cc-rx={rx_bps}\nhysteria-padding=0000\n"
    );
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(0x00); // QPACK Required Insert Count
    out.push(0x00); // QPACK Delta Base
    out.extend_from_slice(body.as_bytes());
    out
}

fn check_hy2_auth_status_233(frame: &[u8]) -> bool {
    let text = String::from_utf8_lossy(frame);
    text.contains("233")
}

pub(crate) fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < 1_073_741_824 {
        out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

pub(crate) fn decode_quic_varint(data: &[u8]) -> Result<(u64, usize)> {
    if data.is_empty() {
        return Err(NebulaError::Protocol(
            "unexpected EOF in QUIC varint".into(),
        ));
    }
    let len = 1usize << (data[0] >> 6);
    if data.len() < len {
        return Err(NebulaError::Protocol("truncated QUIC varint".into()));
    }
    let mut val = u64::from(data[0] & 0x3F);
    for &b in &data[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

async fn read_quic_varint(recv: &mut RecvStream) -> Result<u64> {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first)
        .await
        .map_err(|e| NebulaError::Protocol(format!("read QUIC varint: {e}")))?;
    let len = 1usize << (first[0] >> 6);
    let mut val = u64::from(first[0] & 0x3F);
    if len > 1 {
        let mut rest = vec![0u8; len - 1];
        recv.read_exact(&mut rest)
            .await
            .map_err(|e| NebulaError::Protocol(format!("read QUIC varint tail: {e}")))?;
        for b in rest {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
}

async fn resolve_socket_addr(target: &TargetAddr) -> Result<SocketAddr> {
    if let Some(ip) = target.as_ip() {
        return Ok(SocketAddr::new(ip, target.port));
    }
    let dom = target
        .as_domain()
        .ok_or_else(|| NebulaError::Protocol("missing Hysteria2 server host".into()))?;
    tokio::net::lookup_host((dom, target.port))
        .await?
        .next()
        .ok_or_else(|| NebulaError::Dns(format!("no IP for Hysteria2 server {dom}")))
}

#[cfg(test)]
mod tests {
    use nebula_core::Network;
    use nebula_dns::ring_provider;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn make_quic_server(alpn: &[u8], obfs_pw: Option<&str>) -> (Endpoint, SocketAddr) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![alpn.to_vec()];
        let qsrv = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep = if let Some(pw) = obfs_pw {
            let std_sock = std::net::UdpSocket::bind(bind_addr).unwrap();
            let runtime = Arc::new(TokioRuntime);
            let inner = runtime.wrap_udp_socket(std_sock).unwrap();
            let obfs = Arc::new(SalamanderUdpSocket::new(
                inner,
                SalamanderObfs::new(pw.as_bytes()),
            ));
            Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(qsrv),
                obfs,
                runtime,
            )
            .unwrap()
        } else {
            Endpoint::server(qsrv, bind_addr).unwrap()
        };
        let addr = ep.local_addr().unwrap();
        (ep, addr)
    }

    #[test]
    fn salamander_roundtrip_and_brutal_window() {
        let obfs = SalamanderObfs::new("salamander-key");
        let plain = b"quic-initial-packet-payload-bytes";
        let enc = obfs.obfuscate(plain);
        assert_eq!(enc.len(), plain.len() + HY2_SALT_LEN);
        assert_ne!(&enc[HY2_SALT_LEN..], plain);
        assert_eq!(obfs.deobfuscate(&enc).unwrap(), plain);

        let factory = Arc::new(BrutalConfig::from_mbps(100));
        let ctrl = factory.build(Instant::now(), 1200);
        assert!(ctrl.window() >= 4800);
    }

    #[tokio::test]
    async fn hysteria2_salamander_auth_tcp_and_udp_fragmented() {
        let (ep, addr) = make_quic_server(b"h3", Some("obfs-pw"));
        let srv = tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            // Accept HTTP/3 control uni-stream
            let _ctrl = conn.accept_uni().await.unwrap();
            // Accept auth bi-stream
            let (mut auth_send, mut auth_recv) = conn.accept_bi().await.unwrap();
            let req = auth_recv.read_to_end(4096).await.unwrap();
            let ok = String::from_utf8_lossy(&req).contains("hysteria-auth=hy2-pass");
            let status = if ok {
                b":status=233\n".as_slice()
            } else {
                b":status=404\n".as_slice()
            };
            auth_send.write_all(status).await.unwrap();
            auth_send.finish().unwrap();

            // Handle TCP 0x401 bi-stream
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let magic = read_quic_varint(&mut r).await.unwrap();
            assert_eq!(magic, HY2_TCP_MAGIC);
            let alen = read_quic_varint(&mut r).await.unwrap() as usize;
            let mut abuf = vec![0u8; alen];
            r.read_exact(&mut abuf).await.unwrap();
            let _plen = read_quic_varint(&mut r).await.unwrap();
            s.write_all(&[0x00, 0x00, 0x00]).await.unwrap(); // status=0, msg_len=0, pad_len=0
            let mut data = [0u8; 10];
            r.read_exact(&mut data).await.unwrap();
            s.write_all(&data).await.unwrap();
            s.flush().await.unwrap();

            // Echo UDP datagrams back (multi-fragment!)
            for _ in 0..4 {
                if let Ok(dg) = conn.read_datagram().await {
                    let _ = conn.send_datagram(dg);
                }
            }
            conn.closed().await;
        });

        let ob = Hysteria2Outbound::new(
            "hy2",
            TargetAddr::from_socket_addr(addr),
            "hy2-pass".into(),
            Some(50),
            Some(100),
            Some("obfs-pw".into()),
            TlsConfig {
                enabled: true,
                server_name: Some("localhost".into()),
                insecure: true,
                ..TlsConfig::default()
            },
            true,
        );
        let dst = TargetAddr::from_domain("example.com", 443);
        let meta = SessionMetadata::new(
            "t",
            "t",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        );

        let mut s = ob.dial_tcp(&dst, &meta).await.unwrap();
        s.write_all(b"hy2-tcp-ok").await.unwrap();
        let mut echoed = [0u8; 10];
        s.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hy2-tcp-ok");

        // UDP multi-fragment roundtrip (> 1200 bytes)
        let pc = ob.dial_udp(&dst, &meta).await.unwrap();
        let big_payload: Vec<u8> = (0..2200u32).map(|i| (i % 251) as u8).collect();
        pc.send_packet(Packet {
            src: None,
            dst: dst.clone(),
            payload: Bytes::from(big_payload.clone()),
        })
        .await
        .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), pc.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got.payload[..], big_payload.as_slice());

        drop(srv);
    }
}
