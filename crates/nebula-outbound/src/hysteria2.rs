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
use nebula_transport::DirectDialer;
use parking_lot::Mutex;
use quinn::congestion::{Controller, ControllerFactory};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, ClientConfig, Connection, Endpoint, Runtime, TokioRuntime, UdpPoller};
use quinn::{RecvStream, SendStream};
use rand::RngCore;
use rustls_pki_types::pem::PemObject;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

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

    /// Obfuscates `payload` into `out` (must have length >= `HY2_SALT_LEN + payload.len()`).
    pub fn obfuscate_into(&self, payload: &[u8], out: &mut [u8]) -> usize {
        let mut salt = [0u8; HY2_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = self.keystream_hash(&salt);
        out[..HY2_SALT_LEN].copy_from_slice(&salt);
        for (i, &b) in payload.iter().enumerate() {
            out[HY2_SALT_LEN + i] = b ^ key[i & 31];
        }
        HY2_SALT_LEN + payload.len()
    }

    /// De-obfuscates a Salamander packet in place, returning plaintext length.
    pub fn deobfuscate_in_place(&self, packet: &mut [u8]) -> Option<usize> {
        if packet.len() < HY2_SALT_LEN {
            return None;
        }
        let mut salt = [0u8; HY2_SALT_LEN];
        salt.copy_from_slice(&packet[..HY2_SALT_LEN]);
        let key = self.keystream_hash(&salt);
        let pt_len = packet.len() - HY2_SALT_LEN;
        packet.copy_within(HY2_SALT_LEN.., 0);
        for (i, b) in packet[..pt_len].iter_mut().enumerate() {
            *b ^= key[i & 31];
        }
        Some(pt_len)
    }

    /// Obfuscates `payload` into a newly allocated buffer prefixed with an 8-byte random salt.
    pub fn obfuscate(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; HY2_SALT_LEN + payload.len()];
        self.obfuscate_into(payload, &mut out);
        out
    }

    /// De-obfuscates a Salamander packet returning the original QUIC datagram.
    pub fn deobfuscate(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < HY2_SALT_LEN {
            return None;
        }
        let mut out = packet.to_vec();
        let n = self.deobfuscate_in_place(&mut out)?;
        out.truncate(n);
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
        if HY2_SALT_LEN + transmit.contents.len() <= 2048 {
            let mut stack = [0u8; 2048];
            let n = self.obfs.obfuscate_into(transmit.contents, &mut stack);
            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &stack[..n],
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)
        } else {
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
            if let Some(pt_len) = self.obfs.deobfuscate_in_place(&mut bufs[i][..len]) {
                meta[i].len = pt_len;
                meta[i].stride = pt_len;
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

type UdpDemuxMap = Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>;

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
    dialer: DirectDialer,
    conn: tokio::sync::Mutex<Option<(Connection, UdpDemuxMap)>>,
    active_conn: Mutex<Option<Connection>>,
    next_session_id: AtomicU32,
}

impl Drop for Hysteria2Outbound {
    fn drop(&mut self) {
        if let Some(conn) = self.active_conn.lock().take() {
            conn.close(0u32.into(), b"outbound dropped");
        }
    }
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
        dialer: DirectDialer,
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
            dialer,
            conn: tokio::sync::Mutex::new(None),
            active_conn: Mutex::new(None),
            next_session_id: AtomicU32::new(1),
        }
    }

    async fn get_connection(
        &self,
    ) -> Result<(Connection, UdpDemuxMap)> {
        let mut guard = self.conn.lock().await;
        if let Some((existing, demux)) = guard.as_ref()
            && existing.close_reason().is_none()
        {
            return Ok((existing.clone(), Arc::clone(demux)));
        }

        let server_addr = self
            .dialer
            .resolve_target(&self.server)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| NebulaError::Dns(format!("no address for {}", self.server)))?;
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
        let custom_roots = self.tls.ca_cert_path.as_deref().and_then(|p| {
            let mut store = rustls::RootCertStore::empty();
            let data = std::fs::read(p).ok()?;
            let mut cursor = std::io::Cursor::new(data);
            for cert in rustls_pki_types::CertificateDer::pem_reader_iter(&mut cursor).flatten() {
                let _ = store.add(cert);
            }
            (!store.is_empty()).then_some(store)
        });
        let tls_cfg = build_tls_client_config(self.tls.insecure, custom_roots, alpn)?;
        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| NebulaError::Tls(format!("invalid Hysteria2 TLS config: {e}")))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        if let Some(up) = self.up_mbps {
            transport.congestion_controller_factory(Arc::new(BrutalConfig::from_mbps(up)));
        }
        client_cfg.transport_config(Arc::new(transport));

        let std_sock = self.dialer.bind_std_udp_for(server_addr)?;
        let runtime = Arc::new(TokioRuntime);
        let mut endpoint = if let Some(obfs_pw) = &self.obfs_password {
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
            Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, runtime)?
        };
        endpoint.set_default_client_config(client_cfg);

        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            endpoint
                .connect(server_addr, &sni)
                .map_err(|e| NebulaError::Protocol(format!("Hysteria2 connect error: {e}")))?,
        )
        .await
        .map_err(|_| NebulaError::Timeout("Hysteria2 QUIC handshake timed out".into()))?
        .map_err(|e| NebulaError::Protocol(format!("Hysteria2 QUIC handshake failed: {e}")))?;

        // Perform HTTP/3 control stream + POST /auth handshake expecting status 233.
        match tokio::time::timeout(Duration::from_secs(10), self.perform_h3_auth(&conn)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                conn.close(0u32.into(), b"auth failed");
                return Err(e);
            }
            Err(_) => {
                conn.close(0u32.into(), b"auth timeout");
                return Err(NebulaError::Timeout("Hysteria2 H3 auth timed out".into()));
            }
        }

        // Spawn a single per-connection UDP datagram demux loop so concurrent sessions
        // never consume or drop each other's packets.
        let demux: UdpDemuxMap = Arc::new(Mutex::new(HashMap::new()));
        let demux_task = Arc::clone(&demux);
        let conn_task = conn.clone();
        tokio::spawn(async move {
            while let Ok(dgram) = conn_task.read_datagram().await {
                if dgram.len() < 8 {
                    continue;
                }
                let sid = u32::from_be_bytes(dgram[0..4].try_into().unwrap());
                let maybe_tx = demux_task.lock().get(&sid).cloned();
                if let Some(tx) = maybe_tx {
                    let _ = tx.try_send(dgram);
                }
            }
            demux_task.lock().clear();
        });

        *self.active_conn.lock() = Some(conn.clone());
        *guard = Some((conn.clone(), Arc::clone(&demux)));
        Ok((conn, demux))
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
        let (conn, _) = self.get_connection().await?;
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
        const MAX_HY2_TCP_MSG_LEN: usize = 4096;
        const MAX_HY2_TCP_PAD_LEN: usize = 4096;
        let msg_len_u64 = read_quic_varint(&mut recv).await?;
        let msg_len = usize::try_from(msg_len_u64)
            .ok()
            .filter(|&n| n <= MAX_HY2_TCP_MSG_LEN)
            .ok_or_else(|| NebulaError::Protocol(format!("Hy2 TCP msg_len too large: {msg_len_u64}")))?;
        let mut msg = vec![0u8; msg_len];
        if msg_len > 0 {
            recv.read_exact(&mut msg)
                .await
                .map_err(|e| NebulaError::Protocol(format!("Hy2 read TCP msg: {e}")))?;
        }
        let pad_len_u64 = read_quic_varint(&mut recv).await?;
        let mut pad_rem = usize::try_from(pad_len_u64)
            .ok()
            .filter(|&n| n <= MAX_HY2_TCP_PAD_LEN)
            .ok_or_else(|| NebulaError::Protocol(format!("Hy2 TCP pad_len too large: {pad_len_u64}")))?;
        let mut discard = [0u8; 512];
        while pad_rem > 0 {
            let take = pad_rem.min(discard.len());
            recv.read_exact(&mut discard[..take])
                .await
                .map_err(|e| NebulaError::Protocol(format!("Hy2 read TCP pad: {e}")))?;
            pad_rem -= take;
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
        let (conn, demux) = self.get_connection().await?;
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, rx) = mpsc::channel(256);
        demux.lock().insert(session_id, rx_tx);
        Ok(Box::new(Hy2UdpPacketConn {
            conn,
            session_id,
            demux,
            rx: tokio::sync::Mutex::new(rx),
            next_pkt_id: AtomicU32::new(1),
            reassembly: Mutex::new(HashMap::new()),
        }))
    }
}

const HY2_MAX_REASSEMBLY_ENTRIES: usize = 64;
const HY2_MAX_REASSEMBLY_FRAGS: u8 = 64;
const HY2_MAX_REASSEMBLED_BYTES: usize = 65_535;
const HY2_REASSEMBLY_TTL: Duration = Duration::from_secs(5);

struct FragmentBuffer {
    total: u8,
    addr: String,
    created: std::time::Instant,
    total_bytes: usize,
    parts: HashMap<u8, Bytes>,
}

struct Hy2UdpPacketConn {
    conn: Connection,
    session_id: u32,
    demux: UdpDemuxMap,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    next_pkt_id: AtomicU32,
    reassembly: Mutex<HashMap<u16, FragmentBuffer>>,
}

impl Drop for Hy2UdpPacketConn {
    fn drop(&mut self) {
        self.demux.lock().remove(&self.session_id);
    }
}

#[async_trait]
impl PacketConn for Hy2UdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut rx = self.rx.lock().await;
        loop {
            let dgram = rx
                .recv()
                .await
                .ok_or_else(|| NebulaError::Closed("Hy2 UDP session closed".into()))?;
            if dgram.len() < 8 {
                continue;
            }
            let pkt_id = u16::from_be_bytes(dgram[4..6].try_into().unwrap());
            let frag_id = dgram[6];
            let frag_count = dgram[7];
            let Ok((addr_len_u64, c)) = decode_quic_varint(&dgram[8..]) else {
                continue;
            };
            let Ok(addr_len) = usize::try_from(addr_len_u64) else {
                continue;
            };
            let Some(addr_start) = 8usize.checked_add(c) else {
                continue;
            };
            let Some(addr_end) = addr_start.checked_add(addr_len) else {
                continue;
            };
            if addr_end > dgram.len() {
                continue;
            }
            let addr_str = std::str::from_utf8(&dgram[addr_start..addr_end]).unwrap_or("0.0.0.0:0");
            let frag_bytes = dgram.slice(addr_end..);

            if frag_count <= 1 {
                let target = addr_str
                    .parse::<TargetAddr>()
                    .unwrap_or_else(|_| TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap()));
                return Ok(Packet {
                    src: Some(target.clone()),
                    dst: target,
                    payload: frag_bytes,
                });
            }
            if frag_count > HY2_MAX_REASSEMBLY_FRAGS || frag_id >= frag_count {
                continue;
            }

            let assembled = {
                let now = std::time::Instant::now();
                let mut map = self.reassembly.lock();
                map.retain(|_, v| now.duration_since(v.created) < HY2_REASSEMBLY_TTL);
                if map.len() >= HY2_MAX_REASSEMBLY_ENTRIES
                    && !map.contains_key(&pkt_id)
                    && let Some(&oldest) =
                        map.iter().min_by_key(|(_, v)| v.created).map(|(k, _)| k)
                {
                    map.remove(&oldest);
                }
                let entry = map.entry(pkt_id).or_insert_with(|| FragmentBuffer {
                    total: frag_count,
                    addr: addr_str.to_string(),
                    created: now,
                    total_bytes: 0,
                    parts: HashMap::new(),
                });
                if entry.total != frag_count {
                    map.remove(&pkt_id);
                    continue;
                }
                let old_len = entry.parts.get(&frag_id).map_or(0, Bytes::len);
                let new_total = entry.total_bytes - old_len + frag_bytes.len();
                if new_total > HY2_MAX_REASSEMBLED_BYTES {
                    map.remove(&pkt_id);
                    continue;
                }
                entry.total_bytes = new_total;
                entry.parts.insert(frag_id, frag_bytes);
                if entry.parts.len() == entry.total as usize {
                    let done = map.remove(&pkt_id).unwrap();
                    let mut out = BytesMut::with_capacity(done.total_bytes);
                    for idx in 0..done.total {
                        if let Some(p) = done.parts.get(&idx) {
                            out.extend_from_slice(p);
                        }
                    }
                    Some((done.addr, out.freeze()))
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
                    payload,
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
        self.demux.lock().remove(&self.session_id);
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

fn qpack_encode_int(mut value: usize, prefix_bits: u8, first_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(first_mask | (value as u8));
        return;
    }
    out.push(first_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn qpack_encode_literal_name_value(name: &str, value: &str, out: &mut Vec<u8>) {
    // Literal Field Line with Literal Name (RFC 9204 §4.5.6): 001N H(0) + 3-bit name len
    qpack_encode_int(name.len(), 3, 0x20, out);
    out.extend_from_slice(name.as_bytes());
    // Value: H(0) + 7-bit len
    qpack_encode_int(value.len(), 7, 0x00, out);
    out.extend_from_slice(value.as_bytes());
}

fn qpack_encode_static_ref_literal_val(static_idx: usize, value: &str, out: &mut Vec<u8>) {
    // Literal Field Line with Name Reference (RFC 9204 §4.5.4): 01NT(1=static) + 4-bit index
    qpack_encode_int(static_idx, 4, 0x50, out);
    qpack_encode_int(value.len(), 7, 0x00, out);
    out.extend_from_slice(value.as_bytes());
}

fn qpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    let first = *data.get(*pos)?;
    *pos += 1;
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (first as usize) & max_prefix;
    if val < max_prefix {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize) << shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

fn qpack_decode_str_raw(data: &[u8], pos: &mut usize) -> Option<(bool, Vec<u8>)> {
    let first = *data.get(*pos)?;
    let huffman = (first & 0x80) != 0;
    let len = qpack_decode_int(data, pos, 7)?;
    let end = (*pos).checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some((huffman, slice.to_vec()))
}

fn is_qpack_status_233(huffman: bool, val: &[u8]) -> bool {
    if huffman {
        // RFC 7541 Appendix B Huffman encoding of "233": '2'=00010, '3'=00011, '3'=00011, pad=1 -> 0x10 0xC7
        val == [0x10, 0xC7]
    } else {
        val == b"233"
    }
}

/// Encodes Hysteria2 HTTP/3 `POST /auth` request headers using RFC 9204 QPACK.
fn encode_hy2_auth_headers(password: &str, rx_bps: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + password.len());
    out.push(0x00); // QPACK Required Insert Count = 0
    out.push(0x00); // QPACK Delta Base = 0
    // Static Table index 20: `:method: POST` (0xD4)
    qpack_encode_int(20, 6, 0xC0, &mut out);
    // Static Table index 23: `:scheme: https` (0xD7) — required by RFC 9114 §4.3.1
    qpack_encode_int(23, 6, 0xC0, &mut out);
    // Static Table index 1: `:path: /` -> name ref `:path`, value `/auth`
    qpack_encode_static_ref_literal_val(1, "/auth", &mut out);
    // Static Table index 0: `:authority` -> value `hysteria`
    qpack_encode_static_ref_literal_val(0, "hysteria", &mut out);
    // Hysteria2 auth headers
    qpack_encode_literal_name_value("hysteria-auth", password, &mut out);
    let rx_str = rx_bps.to_string();
    qpack_encode_literal_name_value("hysteria-cc-rx", &rx_str, &mut out);
    qpack_encode_literal_name_value("hysteria-padding", "0000", &mut out);
    out
}

/// Decodes an HTTP/3 HEADERS frame payload (QPACK) and verifies `:status == 233`
/// (supporting both plain and RFC 7541 Huffman-encoded values).
fn check_hy2_auth_status_233(frame: &[u8]) -> bool {
    if frame.len() < 3 {
        return false;
    }
    let mut pos = 0usize;
    let payload = if frame[0] == 0x01 {
        if let Ok((flen, used)) = decode_quic_varint(&frame[1..]) {
            let start = 1 + used;
            let end = start.saturating_add(flen as usize).min(frame.len());
            &frame[start..end]
        } else {
            frame
        }
    } else {
        frame
    };
    if payload.len() < 3 {
        return false;
    }
    let _ = qpack_decode_int(payload, &mut pos, 8);
    let _ = qpack_decode_int(payload, &mut pos, 7);
    while pos < payload.len() {
        let b = payload[pos];
        if (b & 0x80) != 0 {
            let Some(_) = qpack_decode_int(payload, &mut pos, 6) else {
                break;
            };
        } else if (b & 0xC0) == 0x40 {
            let is_static = (b & 0x10) != 0;
            let Some(idx) = qpack_decode_int(payload, &mut pos, 4) else {
                break;
            };
            let Some((huff, val)) = qpack_decode_str_raw(payload, &mut pos) else {
                break;
            };
            if is_static && matches!(idx, 24..=28 | 63..=71) {
                return is_qpack_status_233(huff, &val);
            }
        } else if (b & 0xE0) == 0x20 {
            let huff_name = (b & 0x08) != 0;
            let Some(nlen) = qpack_decode_int(payload, &mut pos, 3) else {
                break;
            };
            let Some(nend) = pos.checked_add(nlen) else {
                break;
            };
            let Some(name) = payload.get(pos..nend) else {
                break;
            };
            pos = nend;
            let Some((huff_val, val)) = qpack_decode_str_raw(payload, &mut pos) else {
                break;
            };
            if !huff_name && name.eq_ignore_ascii_case(b":status") {
                return is_qpack_status_233(huff_val, &val);
            }
        } else {
            break;
        }
    }
    false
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
        let mut rest = [0u8; 7];
        recv.read_exact(&mut rest[..len - 1])
            .await
            .map_err(|e| NebulaError::Protocol(format!("read QUIC varint tail: {e}")))?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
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

    #[test]
    fn hy2_qpack_auth_headers_and_status_233() {
        let req = encode_hy2_auth_headers("my-secret", 1_000_000);
        // Must contain QPACK prefix [0,0], :method POST (0xD4), :scheme https (0xD7)
        assert_eq!(&req[..4], &[0x00, 0x00, 0xD4, 0xD7]);
        assert!(req.windows(b"hysteria-auth".len()).any(|w| w == b"hysteria-auth"));
        assert!(req.windows(b"my-secret".len()).any(|w| w == b"my-secret"));

        // Plain QPACK :status=233 (static index 25)
        let mut plain_233 = vec![0x00u8, 0x00u8];
        qpack_encode_static_ref_literal_val(25, "233", &mut plain_233);
        assert!(check_hy2_auth_status_233(&plain_233));

        // Huffman QPACK :status=233 (RFC 7541 Appendix B: "233" -> [0x10, 0xC7], H=1 -> len byte 0x82)
        let huff_233 = [0x00u8, 0x00u8, 0x5F, 0x0A, 0x82, 0x10, 0xC7];
        assert!(check_hy2_auth_status_233(&huff_233));

        // Plain :status=404 must be rejected
        let mut plain_404 = vec![0x00u8, 0x00u8];
        qpack_encode_static_ref_literal_val(25, "404", &mut plain_404);
        assert!(!check_hy2_auth_status_233(&plain_404));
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
            let ok = req.windows(b"hy2-pass".len()).any(|w| w == b"hy2-pass");
            let status_val = if ok { "233" } else { "404" };
            let mut resp_hdr = vec![0x00u8, 0x00u8];
            qpack_encode_static_ref_literal_val(25, status_val, &mut resp_hdr);
            auth_send.write_all(&resp_hdr).await.unwrap();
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
            DirectDialer::new(None, None, None, false, Duration::from_secs(3)),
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
