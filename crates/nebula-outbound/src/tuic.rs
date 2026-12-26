//! TUIC v5 outbound over `quinn` QUIC supporting TLS exporter authentication,
//! TCP `Connect`, UDP `Packet` (`native` datagram and `quic` uni-stream modes),
//! `Dissociate`, `Heartbeat`, and configurable congestion control (`bbr`, `cubic`, `new_reno`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::TlsConfig;
use nebula_core::{
    Host, NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata,
    TargetAddr,
};
use nebula_dns::build_tls_client_config;
use nebula_transport::DirectDialer;
use parking_lot::Mutex;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint};
use rustls_pki_types::pem::PemObject;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::hysteria2::QuinnBiStream;

const TUIC_VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

/// UDP relay framing mode for TUIC v5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuicUdpMode {
    /// QUIC unreliable datagrams (`native`).
    Native,
    /// QUIC unidirectional streams (`quic`).
    Quic,
}

impl TuicUdpMode {
    /// Parses `native` or `quic`.
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("quic") {
            Self::Quic
        } else {
            Self::Native
        }
    }
}

type TuicUdpDemuxMap = Arc<Mutex<HashMap<u16, mpsc::Sender<Bytes>>>>;

/// TUIC v5 outbound client over `quinn`.
pub struct TuicOutbound {
    tag: String,
    server: TargetAddr,
    uuid: [u8; 16],
    password: String,
    udp_mode: TuicUdpMode,
    congestion_control: String,
    reduce_rtt: bool,
    tls: TlsConfig,
    udp: bool,
    dialer: DirectDialer,
    conn: tokio::sync::Mutex<Option<(Connection, TuicUdpDemuxMap)>>,
    active_conn: Mutex<Option<Connection>>,
    next_assoc_id: AtomicU16,
}

impl Drop for TuicOutbound {
    fn drop(&mut self) {
        if let Some(conn) = self.active_conn.lock().take() {
            conn.close(0u32.into(), b"outbound dropped");
        }
    }
}

impl TuicOutbound {
    /// Creates a new TUIC v5 outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        uuid_str: &str,
        password: String,
        udp_mode: &str,
        congestion_control: String,
        reduce_rtt: bool,
        tls: TlsConfig,
        udp: bool,
        dialer: DirectDialer,
    ) -> Result<Self> {
        let uuid = Uuid::parse_str(uuid_str.trim())
            .map_err(|e| NebulaError::Config(format!("invalid TUIC UUID '{uuid_str}': {e}")))?;
        Ok(Self {
            tag: tag.into(),
            server,
            uuid: *uuid.as_bytes(),
            password,
            udp_mode: TuicUdpMode::parse(udp_mode),
            congestion_control,
            reduce_rtt,
            tls,
            udp,
            dialer,
            conn: tokio::sync::Mutex::new(None),
            active_conn: Mutex::new(None),
            next_assoc_id: AtomicU16::new(1),
        })
    }

    async fn get_connection(
        &self,
    ) -> Result<(Connection, TuicUdpDemuxMap)> {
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
        let mut tls_cfg = build_tls_client_config(self.tls.insecure, custom_roots, alpn)?;
        if self.reduce_rtt {
            tls_cfg.enable_early_data = true;
        }
        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| NebulaError::Tls(format!("invalid TUIC TLS config: {e}")))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        match self.congestion_control.to_ascii_lowercase().as_str() {
            "cubic" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::CubicConfig::default(),
                ));
            }
            "new_reno" | "newreno" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            _ => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
        }
        client_cfg.transport_config(Arc::new(transport));

        let std_sock = self.dialer.bind_std_udp_for(server_addr)?;
        let mut endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(server_addr, &sni)
            .map_err(|e| NebulaError::Protocol(format!("TUIC connect setup: {e}")))?
            .await
            .map_err(|e| NebulaError::Protocol(format!("TUIC QUIC handshake failed: {e}")))?;

        // Send TUIC v5 Authenticate command using TLS exporter keying material.
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes())
            .map_err(|_| NebulaError::Auth("TUIC TLS exporter failed".into()))?;
        let mut auth_uni = conn
            .open_uni()
            .await
            .map_err(|e| NebulaError::Auth(format!("TUIC open auth uni-stream: {e}")))?;
        let mut auth_frame = Vec::with_capacity(50);
        auth_frame.push(TUIC_VERSION);
        auth_frame.push(CMD_AUTHENTICATE);
        auth_frame.extend_from_slice(&self.uuid);
        auth_frame.extend_from_slice(&token);
        auth_uni
            .write_all(&auth_frame)
            .await
            .map_err(|e| NebulaError::Auth(format!("TUIC write auth: {e}")))?;
        let _ = auth_uni.finish();

        let demux: TuicUdpDemuxMap = Arc::new(Mutex::new(HashMap::new()));
        let demux_task = Arc::clone(&demux);
        let conn_task = conn.clone();
        let udp_mode = self.udp_mode;
        let uni_sem = Arc::new(tokio::sync::Semaphore::new(64));
        tokio::spawn(async move {
            loop {
                match udp_mode {
                    TuicUdpMode::Native => match conn_task.read_datagram().await {
                        Ok(raw) => {
                            if raw.len() < 11 || raw[0] != TUIC_VERSION || raw[1] != CMD_PACKET {
                                continue;
                            }
                            let assoc_id = u16::from_be_bytes([raw[2], raw[3]]);
                            let maybe_tx = demux_task.lock().get(&assoc_id).cloned();
                            if let Some(tx) = maybe_tx {
                                let _ = tx.try_send(raw);
                            }
                        }
                        Err(_) => break,
                    },
                    TuicUdpMode::Quic => match conn_task.accept_uni().await {
                        Ok(mut uni) => {
                            let Ok(permit) = Arc::clone(&uni_sem).try_acquire_owned() else {
                                continue;
                            };
                            let d_task = Arc::clone(&demux_task);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let Ok(Ok(b)) = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    uni.read_to_end(65535),
                                )
                                .await
                                else {
                                    return;
                                };
                                let raw = Bytes::from(b);
                                if raw.len() < 11 || raw[0] != TUIC_VERSION || raw[1] != CMD_PACKET
                                {
                                    return;
                                }
                                let assoc_id = u16::from_be_bytes([raw[2], raw[3]]);
                                let maybe_tx = d_task.lock().get(&assoc_id).cloned();
                                if let Some(tx) = maybe_tx {
                                    let _ = tx.try_send(raw);
                                }
                            });
                        }
                        Err(_) => break,
                    },
                }
            }
            demux_task.lock().clear();
        });

        // Periodic TUIC v5 Heartbeat task (exits immediately when connection closes).
        let hb_conn = conn.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = hb_conn.closed() => break,
                    _ = interval.tick() => {
                        if hb_conn
                            .send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        *self.active_conn.lock() = Some(conn.clone());
        *guard = Some((conn.clone(), Arc::clone(&demux)));
        Ok((conn, demux))
    }

    /// Sends a TUIC v5 `Heartbeat` (`[0x05, 0x04]`) frame.
    pub async fn send_heartbeat(&self) -> Result<()> {
        let (conn, _) = self.get_connection().await?;
        conn.send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
            .map_err(|e| NebulaError::Protocol(format!("TUIC heartbeat failed: {e}")))
    }
}

#[async_trait]
impl Outbound for TuicOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tuic"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        let (conn, _) = self.get_connection().await?;
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| NebulaError::Protocol(format!("TUIC open Connect stream: {e}")))?;
        let mut head = BytesMut::with_capacity(64);
        head.put_u8(TUIC_VERSION);
        head.put_u8(CMD_CONNECT);
        encode_tuic_addr(dst, &mut head)?;
        send.write_all(&head)
            .await
            .map_err(|e| NebulaError::Protocol(format!("TUIC write Connect header: {e}")))?;
        Ok(Box::new(QuinnBiStream { send, recv }))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on TUIC outbound".into(),
            ));
        }
        let (conn, demux) = self.get_connection().await?;
        let (rx_tx, rx) = mpsc::channel(256);
        let assoc_id = {
            let mut map = demux.lock();
            let mut chosen = None;
            for _ in 0..=u16::MAX {
                let candidate = self.next_assoc_id.fetch_add(1, Ordering::Relaxed);
                if let std::collections::hash_map::Entry::Vacant(e) = map.entry(candidate) {
                    e.insert(rx_tx);
                    chosen = Some(candidate);
                    break;
                }
            }
            chosen.ok_or_else(|| NebulaError::Protocol("no free TUIC assoc_id".into()))?
        };
        Ok(Box::new(TuicUdpPacketConn {
            conn,
            assoc_id,
            demux,
            rx: tokio::sync::Mutex::new(rx),
            mode: self.udp_mode,
            next_pkt_id: AtomicU16::new(1),
            reassembly: Mutex::new(HashMap::new()),
            dissociated: AtomicBool::new(false),
        }))
    }
}

const TUIC_MAX_REASSEMBLY_ENTRIES: usize = 64;
const TUIC_MAX_REASSEMBLY_FRAGS: u8 = 64;
const TUIC_MAX_REASSEMBLED_BYTES: usize = 65_535;
const TUIC_REASSEMBLY_TTL: Duration = Duration::from_secs(5);

struct TuicFragBuf {
    total: u8,
    addr: Option<TargetAddr>,
    created: std::time::Instant,
    total_bytes: usize,
    parts: HashMap<u8, Bytes>,
}

struct TuicUdpPacketConn {
    conn: Connection,
    assoc_id: u16,
    demux: TuicUdpDemuxMap,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
    mode: TuicUdpMode,
    next_pkt_id: AtomicU16,
    reassembly: Mutex<HashMap<u16, TuicFragBuf>>,
    dissociated: AtomicBool,
}

impl Drop for TuicUdpPacketConn {
    fn drop(&mut self) {
        self.demux.lock().remove(&self.assoc_id);
        if !self.dissociated.swap(true, Ordering::AcqRel)
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let conn = self.conn.clone();
            let id = self.assoc_id;
            handle.spawn(async move {
                let mut frame = [0u8; 4];
                frame[0] = TUIC_VERSION;
                frame[1] = CMD_DISSOCIATE;
                frame[2..4].copy_from_slice(&id.to_be_bytes());
                if let Ok(mut uni) = conn.open_uni().await {
                    let _ = uni.write_all(&frame).await;
                    let _ = uni.finish();
                }
            });
        }
    }
}

#[async_trait]
impl PacketConn for TuicUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut rx = self.rx.lock().await;
        loop {
            let raw = rx
                .recv()
                .await
                .ok_or_else(|| NebulaError::Closed("TUIC UDP session closed".into()))?;
            if raw.len() < 11 || raw[0] != TUIC_VERSION || raw[1] != CMD_PACKET {
                continue;
            }
            let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
            let frag_total = raw[6];
            let frag_id = raw[7];
            let size = u16::from_be_bytes([raw[8], raw[9]]) as usize;
            let Ok((addr, consumed)) = decode_tuic_addr(&raw[10..]) else {
                continue;
            };
            let Some(payload_start) = 10usize.checked_add(consumed) else {
                continue;
            };
            let payload_end = payload_start.saturating_add(size).min(raw.len());
            if payload_start > payload_end {
                continue;
            }
            let chunk = raw.slice(payload_start..payload_end);

            if frag_total <= 1 {
                let target = addr
                    .unwrap_or_else(|| TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap()));
                return Ok(Packet {
                    src: Some(target.clone()),
                    dst: target,
                    payload: chunk,
                });
            }
            if frag_total > TUIC_MAX_REASSEMBLY_FRAGS || frag_id >= frag_total {
                continue;
            }

            let assembled = {
                let now = std::time::Instant::now();
                let mut map = self.reassembly.lock();
                map.retain(|_, v| now.duration_since(v.created) < TUIC_REASSEMBLY_TTL);
                if map.len() >= TUIC_MAX_REASSEMBLY_ENTRIES
                    && !map.contains_key(&pkt_id)
                    && let Some(&oldest) =
                        map.iter().min_by_key(|(_, v)| v.created).map(|(k, _)| k)
                {
                    map.remove(&oldest);
                }
                let entry = map.entry(pkt_id).or_insert_with(|| TuicFragBuf {
                    total: frag_total,
                    addr: None,
                    created: now,
                    total_bytes: 0,
                    parts: HashMap::new(),
                });
                if entry.total != frag_total {
                    map.remove(&pkt_id);
                    continue;
                }
                let old_len = entry.parts.get(&frag_id).map_or(0, Bytes::len);
                let new_total = entry.total_bytes - old_len + chunk.len();
                if new_total > TUIC_MAX_REASSEMBLED_BYTES {
                    map.remove(&pkt_id);
                    continue;
                }
                entry.total_bytes = new_total;
                if frag_id == 0 && addr.is_some() {
                    entry.addr = addr;
                }
                entry.parts.insert(frag_id, chunk);
                if entry.parts.len() == entry.total as usize {
                    let done = map.remove(&pkt_id).unwrap();
                    let mut out = BytesMut::with_capacity(done.total_bytes);
                    for i in 0..done.total {
                        if let Some(p) = done.parts.get(&i) {
                            out.extend_from_slice(p);
                        }
                    }
                    Some((done.addr, out.freeze()))
                } else {
                    None
                }
            };
            if let Some((a, out)) = assembled {
                let target =
                    a.unwrap_or_else(|| TargetAddr::from_socket_addr("0.0.0.0:0".parse().unwrap()));
                return Ok(Packet {
                    src: Some(target.clone()),
                    dst: target,
                    payload: out,
                });
            }
        }
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let len_u16 = u16::try_from(packet.payload.len()).map_err(|_| {
            NebulaError::Protocol(format!(
                "TUIC UDP packet too large: {} bytes",
                packet.payload.len()
            ))
        })?;
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let mut frame = BytesMut::with_capacity(64 + packet.payload.len());
        frame.put_u8(TUIC_VERSION);
        frame.put_u8(CMD_PACKET);
        frame.put_u16(self.assoc_id);
        frame.put_u16(pkt_id);
        frame.put_u8(1); // frag_total
        frame.put_u8(0); // frag_id
        frame.put_u16(len_u16);
        encode_tuic_addr(&packet.dst, &mut frame)?;
        frame.put_slice(&packet.payload);

        match self.mode {
            TuicUdpMode::Native => {
                self.conn
                    .send_datagram(frame.freeze())
                    .map_err(|e| NebulaError::Protocol(format!("TUIC send datagram: {e}")))?;
            }
            TuicUdpMode::Quic => {
                let mut uni = self
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| NebulaError::Protocol(format!("TUIC open UDP uni: {e}")))?;
                uni.write_all(&frame)
                    .await
                    .map_err(|e| NebulaError::Protocol(format!("TUIC write UDP uni: {e}")))?;
                let _ = uni.finish();
            }
        }
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        self.demux.lock().remove(&self.assoc_id);
        if self.dissociated.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let mut frame = BytesMut::with_capacity(4);
        frame.put_u8(TUIC_VERSION);
        frame.put_u8(CMD_DISSOCIATE);
        frame.put_u16(self.assoc_id);
        if let Ok(mut uni) = self.conn.open_uni().await {
            let _ = uni.write_all(&frame).await;
            let _ = uni.finish();
        }
        Ok(())
    }
}

/// Encodes a [`TargetAddr`] using TUIC v5 address format (`0x00` Domain, `0x01` IPv4, `0x02` IPv6).
pub fn encode_tuic_addr(addr: &TargetAddr, out: &mut BytesMut) -> Result<()> {
    match &addr.host {
        Host::Domain(dom) => {
            let b = dom.as_bytes();
            let len = u8::try_from(b.len())
                .map_err(|_| NebulaError::Protocol("TUIC domain exceeds 255 bytes".into()))?;
            out.put_u8(0x00);
            out.put_u8(len);
            out.put_slice(b);
        }
        Host::Ip(IpAddr::V4(v4)) => {
            out.put_u8(0x01);
            out.put_slice(&v4.octets());
        }
        Host::Ip(IpAddr::V6(v6)) => {
            out.put_u8(0x02);
            out.put_slice(&v6.octets());
        }
    }
    out.put_u16(addr.port);
    Ok(())
}

/// Decodes a TUIC v5 address returning `(Option<TargetAddr>, bytes_consumed)`.
pub fn decode_tuic_addr(buf: &[u8]) -> Result<(Option<TargetAddr>, usize)> {
    if buf.is_empty() {
        return Err(NebulaError::Protocol("empty TUIC address".into()));
    }
    match buf[0] {
        0xFF => Ok((None, 1)),
        0x00 => {
            if buf.len() < 4 {
                return Err(NebulaError::Protocol(
                    "truncated TUIC domain address".into(),
                ));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(NebulaError::Protocol("truncated TUIC domain bytes".into()));
            }
            let dom = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| NebulaError::Protocol("invalid UTF-8 in TUIC domain".into()))?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok((Some(TargetAddr::from_domain(dom, port)), 4 + len))
        }
        0x01 => {
            if buf.len() < 7 {
                return Err(NebulaError::Protocol("truncated TUIC IPv4 address".into()));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((
                Some(TargetAddr::from_socket_addr(SocketAddr::new(
                    IpAddr::V4(ip),
                    port,
                ))),
                7,
            ))
        }
        0x02 => {
            if buf.len() < 19 {
                return Err(NebulaError::Protocol("truncated TUIC IPv6 address".into()));
            }
            let octets: [u8; 16] = buf[1..17].try_into().unwrap();
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((
                Some(TargetAddr::from_socket_addr(SocketAddr::new(
                    IpAddr::V6(ip),
                    port,
                ))),
                19,
            ))
        }
        other => Err(NebulaError::Protocol(format!(
            "unsupported TUIC ATYP {other:#x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use nebula_core::Network;
    use nebula_dns::ring_provider;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn tuic_v5_auth_tcp_and_native_and_quic_udp() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        srv_tls.alpn_protocols = vec![b"h3".to_vec()];
        let qsrv = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let ep = Endpoint::server(qsrv, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = ep.local_addr().unwrap();

        let uuid_str = "22222222-3333-4444-8555-666666666666";
        let uuid_bytes = *Uuid::parse_str(uuid_str).unwrap().as_bytes();
        let password = "tuic-secret-password";

        let srv = tokio::spawn(async move {
            for mode_idx in 0..2 {
                let conn = ep.accept().await.unwrap().await.unwrap();
                tokio::spawn(async move {
                    // Verify Authenticate uni-stream via TLS exporter
                    let mut auth_uni = conn.accept_uni().await.unwrap();
                    let auth = auth_uni.read_to_end(128).await.unwrap();
                    assert_eq!(auth[0], TUIC_VERSION);
                    assert_eq!(auth[1], CMD_AUTHENTICATE);
                    let mut expected_tok = [0u8; 32];
                    conn.export_keying_material(
                        &mut expected_tok,
                        &uuid_bytes,
                        password.as_bytes(),
                    )
                    .unwrap();
                    assert_eq!(&auth[2..18], &uuid_bytes);
                    assert_eq!(&auth[18..50], &expected_tok);

                    // TCP Connect
                    let (mut s, mut r) = conn.accept_bi().await.unwrap();
                    let mut hdr = [0u8; 2];
                    r.read_exact(&mut hdr).await.unwrap();
                    assert_eq!(hdr, [TUIC_VERSION, CMD_CONNECT]);
                    let mut rest = [0u8; 64];
                    let n = r.read(&mut rest).await.unwrap().unwrap();
                    let (_, used) = decode_tuic_addr(&rest[..n]).unwrap();
                    let mut echo_data = rest[used..n].to_vec();
                    if echo_data.is_empty() {
                        let mut buf = [0u8; 11];
                        r.read_exact(&mut buf).await.unwrap();
                        echo_data.extend_from_slice(&buf);
                    }
                    s.write_all(&echo_data).await.unwrap();
                    s.flush().await.unwrap();

                    // UDP echo
                    if mode_idx == 0 {
                        let dg = conn.read_datagram().await.unwrap();
                        conn.send_datagram(dg).unwrap();
                    } else {
                        let mut u_in = conn.accept_uni().await.unwrap();
                        let pkt = u_in.read_to_end(4096).await.unwrap();
                        let mut u_out = conn.open_uni().await.unwrap();
                        u_out.write_all(&pkt).await.unwrap();
                        u_out.finish().unwrap();
                    }
                    conn.closed().await;
                });
            }
        });

        for mode in ["native", "quic"] {
            let ob = TuicOutbound::new(
                "tuic",
                TargetAddr::from_socket_addr(addr),
                uuid_str,
                password.into(),
                mode,
                "bbr".into(),
                true,
                TlsConfig {
                    enabled: true,
                    server_name: Some("localhost".into()),
                    insecure: true,
                    ..TlsConfig::default()
                },
                true,
                DirectDialer::new(None, None, None, false, Duration::from_secs(3)),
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
            s.write_all(b"tuic-tcp-ok").await.unwrap();
            let mut buf = [0u8; 11];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"tuic-tcp-ok");

            let pc = ob.dial_udp(&dst, &meta).await.unwrap();
            pc.send_packet(Packet {
                src: None,
                dst: dst.clone(),
                payload: Bytes::from_static(b"tuic-udp-ok"),
            })
            .await
            .unwrap();
            let got = tokio::time::timeout(Duration::from_secs(3), pc.recv_packet())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got.payload[..], b"tuic-udp-ok");
            pc.close().await.unwrap();
        }
        srv.await.unwrap();
    }
}
