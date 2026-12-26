//! Pure-Rust **Mieru v3** encrypted TCP/UDP multiplexed outbound client.
//!
//! Features:
//! - Time-slotted HKDF-SHA256 key derivation from `(username, password, 30-min slot)`
//! - ChaCha20-Poly1305 encrypted metadata header + payload + random suffix padding
//! - Pooled multiplexed sessions (`MULTIPLEXING_OFF` / `LOW` / `MIDDLE` / `HIGH`)
//! - TCP and UDP transport support with optional `port_range` selection

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::Dialer;
use parking_lot::Mutex;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const PROTO_OPEN_SESSION_REQ: u8 = 0x01;
const PROTO_OPEN_SESSION_RESP: u8 = 0x02;
const PROTO_CLOSE_SESSION_REQ: u8 = 0x03;
const PROTO_DATA_C2S: u8 = 0x05;
const PROTO_DATA_S2C: u8 = 0x06;

const META_PLAIN_LEN: usize = 16;
const AEAD_TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MAX_PAYLOAD_LEN: usize = 16 * 1024;
const TIME_SLOT_SECS: u64 = 1800;

/// Derives the 32-byte ChaCha20-Poly1305 key for a Mieru account and 30-minute time slot.
pub fn derive_mieru_key(username: &str, password: &str, slot: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(username.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    hasher.update(b"\x00");
    hasher.update(slot.to_be_bytes());
    let ikm = hasher.finalize();
    let hk = Hkdf::<Sha256>::new(Some(b"mieru-v3"), &ikm);
    let mut okm = [0u8; 32];
    let _ = hk.expand(b"session-key", &mut okm);
    okm
}

fn current_slot() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / TIME_SLOT_SECS)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct MieruRecord {
    proto: u8,
    session_id: u32,
    seq: u32,
    payload: Bytes,
}

fn encode_mieru_record(cipher: &ChaCha20Poly1305, rec: &MieruRecord) -> Result<Vec<u8>> {
    let payload_len = rec.payload.len().min(MAX_PAYLOAD_LEN);
    let suffix_len = (rand::random::<u8>() % 32) as usize;
    let body_wire = if payload_len > 0 {
        NONCE_LEN + payload_len + AEAD_TAG_LEN
    } else {
        0
    };
    let mut out =
        Vec::with_capacity(NONCE_LEN + META_PLAIN_LEN + AEAD_TAG_LEN + body_wire + suffix_len);

    let mut meta_nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut meta_nonce);
    out.extend_from_slice(&meta_nonce);
    let meta_start = out.len();
    let mut meta_plain = [0u8; META_PLAIN_LEN];
    meta_plain[0] = rec.proto;
    meta_plain[1..5].copy_from_slice(&rec.session_id.to_be_bytes());
    meta_plain[5..9].copy_from_slice(&rec.seq.to_be_bytes());
    meta_plain[9..11].copy_from_slice(&(payload_len as u16).to_be_bytes());
    meta_plain[11] = suffix_len as u8;
    out.extend_from_slice(&meta_plain);
    let meta_tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&meta_nonce),
            b"",
            &mut out[meta_start..meta_start + META_PLAIN_LEN],
        )
        .map_err(|_| NebulaError::Protocol("Mieru meta encrypt failed".into()))?;
    out.extend_from_slice(&meta_tag);

    if payload_len > 0 {
        let mut body_nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut body_nonce);
        out.extend_from_slice(&body_nonce);
        let body_start = out.len();
        out.extend_from_slice(&rec.payload[..payload_len]);
        let body_tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&body_nonce),
                b"",
                &mut out[body_start..body_start + payload_len],
            )
            .map_err(|_| NebulaError::Protocol("Mieru payload encrypt failed".into()))?;
        out.extend_from_slice(&body_tag);
    }

    if suffix_len > 0 {
        let pad_start = out.len();
        out.resize(pad_start + suffix_len, 0);
        rand::thread_rng().fill_bytes(&mut out[pad_start..]);
    }
    Ok(out)
}

async fn read_mieru_record<R: AsyncRead + Unpin>(
    rd: &mut R,
    cipher: &ChaCha20Poly1305,
) -> Result<MieruRecord> {
    let mut meta_nonce = [0u8; NONCE_LEN];
    rd.read_exact(&mut meta_nonce).await?;
    let mut enc_meta = [0u8; META_PLAIN_LEN + AEAD_TAG_LEN];
    rd.read_exact(&mut enc_meta).await?;
    let meta_tag: [u8; AEAD_TAG_LEN] = enc_meta[META_PLAIN_LEN..].try_into().unwrap();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&meta_nonce),
            b"",
            &mut enc_meta[..META_PLAIN_LEN],
            chacha20poly1305::Tag::from_slice(&meta_tag),
        )
        .map_err(|_| NebulaError::Auth("Mieru metadata auth failed".into()))?;

    let proto = enc_meta[0];
    let session_id = u32::from_be_bytes([enc_meta[1], enc_meta[2], enc_meta[3], enc_meta[4]]);
    let seq = u32::from_be_bytes([enc_meta[5], enc_meta[6], enc_meta[7], enc_meta[8]]);
    let payload_len = u16::from_be_bytes([enc_meta[9], enc_meta[10]]) as usize;
    let suffix_len = enc_meta[11] as usize;

    let payload = if payload_len > 0 {
        let mut body_nonce = [0u8; NONCE_LEN];
        rd.read_exact(&mut body_nonce).await?;
        let mut enc_body = vec![0u8; payload_len + AEAD_TAG_LEN];
        rd.read_exact(&mut enc_body).await?;
        let body_tag: [u8; AEAD_TAG_LEN] = enc_body[payload_len..].try_into().unwrap();
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&body_nonce),
                b"",
                &mut enc_body[..payload_len],
                chacha20poly1305::Tag::from_slice(&body_tag),
            )
            .map_err(|_| NebulaError::Auth("Mieru payload auth failed".into()))?;
        enc_body.truncate(payload_len);
        Bytes::from(enc_body)
    } else {
        Bytes::new()
    };
    if suffix_len > 0 {
        let mut pad = [0u8; 32];
        let mut rem = suffix_len;
        while rem > 0 {
            let take = rem.min(pad.len());
            rd.read_exact(&mut pad[..take]).await?;
            rem -= take;
        }
    }
    Ok(MieruRecord {
        proto,
        session_id,
        seq,
        payload,
    })
}

struct MieruSession {
    write_tx: mpsc::Sender<MieruRecord>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    alive: Arc<AtomicBool>,
    next_sid: AtomicU32,
    slot: u64,
    shutdown: Arc<tokio::sync::Notify>,
}

impl Drop for MieruSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        self.shutdown.notify_waiters();
    }
}

impl MieruSession {
    fn spawn(stream: ProxyStream, cipher: Arc<ChaCha20Poly1305>, slot: u64) -> Arc<Self> {
        let (write_tx, mut write_rx) = mpsc::channel::<MieruRecord>(256);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::new(tokio::sync::Notify::new());

        let (mut rd, mut wr) = tokio::io::split(stream);
        let w_cipher = Arc::clone(&cipher);
        let w_alive = Arc::clone(&alive);
        let w_streams = Arc::clone(&streams);
        let w_shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = w_shutdown.notified() => break,
                    maybe_rec = write_rx.recv() => {
                        let Some(rec) = maybe_rec else { break };
                        let Ok(bytes) = encode_mieru_record(&w_cipher, &rec) else {
                            break;
                        };
                        if wr.write_all(&bytes).await.is_err() {
                            break;
                        }
                        if write_rx.is_empty() && wr.flush().await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = wr.shutdown().await;
            w_alive.store(false, Ordering::Relaxed);
            w_streams.lock().clear();
        });

        let r_cipher = Arc::clone(&cipher);
        let r_alive = Arc::clone(&alive);
        let r_streams = Arc::clone(&streams);
        let r_shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            loop {
                let rec = tokio::select! {
                    _ = r_shutdown.notified() => break,
                    res = read_mieru_record(&mut rd, &r_cipher) => {
                        match res {
                            Ok(r) => r,
                            Err(_) => break,
                        }
                    }
                };
                match rec.proto {
                    PROTO_OPEN_SESSION_RESP => {}
                    PROTO_DATA_S2C => {
                        let tx = r_streams.lock().get(&rec.session_id).cloned();
                        if let Some(tx) = tx {
                            let delivered = match tx.try_send(rec.payload) {
                                Ok(()) => true,
                                Err(mpsc::error::TrySendError::Full(p)) => tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    tx.send(p),
                                )
                                .await
                                .is_ok_and(|r| r.is_ok()),
                                Err(mpsc::error::TrySendError::Closed(_)) => false,
                            };
                            if !delivered {
                                r_streams.lock().remove(&rec.session_id);
                            }
                        }
                    }
                    PROTO_CLOSE_SESSION_REQ => {
                        r_streams.lock().remove(&rec.session_id);
                    }
                    _ => {}
                }
            }
            r_alive.store(false, Ordering::Relaxed);
            r_streams.lock().clear();
        });

        Arc::new(Self {
            write_tx,
            streams,
            alive,
            next_sid: AtomicU32::new(1),
            slot,
            shutdown,
        })
    }

    fn is_usable(&self, cur_slot: u64) -> bool {
        self.alive.load(Ordering::Relaxed)
            && !self.write_tx.is_closed()
            && (self.slot == cur_slot || !self.streams.lock().is_empty())
    }
}

/// Mieru v3 outbound client.
pub struct MieruOutbound {
    tag: String,
    server: TargetAddr,
    port_range: Option<(u16, u16)>,
    username: String,
    password: String,
    transport: String,
    mux_enabled: bool,
    udp: bool,
    dialer: Arc<dyn Dialer>,
    pool: tokio::sync::Mutex<Option<Arc<MieruSession>>>,
}

impl MieruOutbound {
    /// Creates a new Mieru v3 outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        port_range: Option<String>,
        username: String,
        password: String,
        transport: String,
        multiplexing: String,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        let parsed_range = port_range.and_then(|pr| {
            let (a, b) = pr.split_once('-')?;
            let start = a.trim().parse::<u16>().ok()?;
            let end = b.trim().parse::<u16>().ok()?;
            (start <= end).then_some((start, end))
        });
        let mux_enabled = !multiplexing.eq_ignore_ascii_case("MULTIPLEXING_OFF")
            && !multiplexing.eq_ignore_ascii_case("off");
        Self {
            tag: tag.into(),
            server,
            port_range: parsed_range,
            username,
            password,
            transport: transport.to_ascii_uppercase(),
            mux_enabled,
            udp,
            dialer,
            pool: tokio::sync::Mutex::new(None),
        }
    }

    fn pick_server_target(&self) -> TargetAddr {
        if let Some((start, end)) = self.port_range {
            let span = u32::from(end - start) + 1;
            let port = start + (rand::random::<u32>() % span) as u16;
            TargetAddr {
                host: self.server.host.clone(),
                port,
            }
        } else {
            self.server.clone()
        }
    }

    fn build_cipher(&self, slot: u64) -> Arc<ChaCha20Poly1305> {
        let key = derive_mieru_key(&self.username, &self.password, slot);
        Arc::new(ChaCha20Poly1305::new_from_slice(&key).unwrap())
    }

    async fn acquire_session(&self, meta: &SessionMetadata) -> Result<Arc<MieruSession>> {
        let slot = current_slot();
        if !self.mux_enabled {
            let target = self.pick_server_target();
            let stream = self.dialer.dial_tcp(&target, meta).await?;
            return Ok(MieruSession::spawn(stream, self.build_cipher(slot), slot));
        }
        let mut guard = self.pool.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_usable(slot)
        {
            return Ok(Arc::clone(existing));
        }
        let target = self.pick_server_target();
        let stream = self.dialer.dial_tcp(&target, meta).await?;
        let sess = MieruSession::spawn(stream, self.build_cipher(slot), slot);
        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }

    async fn open_logical(
        &self,
        cmd: u8,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<MieruStream> {
        let sess = self.acquire_session(meta).await?;
        let sid = sess.next_sid.fetch_add(1, Ordering::Relaxed);
        let (rx_tx, rx_rx) = mpsc::channel(64);
        sess.streams.lock().insert(sid, rx_tx);
        let stream_obj = MieruStream {
            sid,
            seq: 1,
            write_tx: sess.write_tx.clone(),
            streams: Arc::clone(&sess.streams),
            rx: rx_rx,
            read_buf: BytesMut::new(),
            closed: false,
            reserve_fut: std::sync::Mutex::new(None),
        };

        let mut open_payload = BytesMut::new();
        open_payload.put_u8(cmd);
        dst.encode_socks5(&mut open_payload)?;

        sess.write_tx
            .send(MieruRecord {
                proto: PROTO_OPEN_SESSION_REQ,
                session_id: sid,
                seq: 0,
                payload: open_payload.freeze(),
            })
            .await
            .map_err(|_| NebulaError::Closed("Mieru session closed".into()))?;

        Ok(stream_obj)
    }
}

type MieruPermitFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<MieruRecord>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct MieruStream {
    sid: u32,
    seq: u32,
    write_tx: mpsc::Sender<MieruRecord>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: BytesMut,
    closed: bool,
    reserve_fut: std::sync::Mutex<Option<MieruPermitFuture>>,
}

impl Drop for MieruStream {
    fn drop(&mut self) {
        self.streams.lock().remove(&self.sid);
        if !self.closed {
            let _ = self.write_tx.try_send(MieruRecord {
                proto: PROTO_CLOSE_SESSION_REQ,
                session_id: self.sid,
                seq: self.seq,
                payload: Bytes::new(),
            });
        }
    }
}

impl AsyncRead for MieruStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MieruStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed || this.write_tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mieru session closed",
            )));
        }
        let len = buf.len().min(MAX_PAYLOAD_LEN);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        if let Ok(permit) = this.write_tx.try_reserve() {
            let seq = this.seq;
            this.seq = this.seq.wrapping_add(1);
            permit.send(MieruRecord {
                proto: PROTO_DATA_C2S,
                session_id: this.sid,
                seq,
                payload: Bytes::copy_from_slice(&buf[..len]),
            });
            return Poll::Ready(Ok(len));
        }
        let mut guard = this.reserve_fut.lock().unwrap_or_else(|e| e.into_inner());
        let tx_clone = this.write_tx.clone();
        let fut = guard.get_or_insert_with(|| Box::pin(tx_clone.reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                *guard = None;
                let seq = this.seq;
                this.seq = this.seq.wrapping_add(1);
                permit.send(MieruRecord {
                    proto: PROTO_DATA_C2S,
                    session_id: this.sid,
                    seq,
                    payload: Bytes::copy_from_slice(&buf[..len]),
                });
                Poll::Ready(Ok(len))
            }
            Poll::Ready(Err(_)) => {
                *guard = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Mieru session closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            // Keep `sid` in `self.streams` until Drop so TCP half-close reads still succeed.
            let _ = self.write_tx.try_send(MieruRecord {
                proto: PROTO_CLOSE_SESSION_REQ,
                session_id: self.sid,
                seq: self.seq,
                payload: Bytes::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

#[async_trait]
impl Outbound for MieruOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "mieru"
    }

    fn supports_udp(&self) -> bool {
        let _ = &self.transport;
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        Ok(Box::new(self.open_logical(0x01, dst, meta).await?))
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on Mieru outbound".into(),
            ));
        }
        let st = self.open_logical(0x03, dst, meta).await?;
        let (rd, wr) = tokio::io::split(st);
        Ok(Box::new(MieruUdpPacketConn {
            reader: tokio::sync::Mutex::new(rd),
            writer: tokio::sync::Mutex::new(wr),
            dst: dst.clone(),
        }))
    }
}

struct MieruUdpPacketConn {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<MieruStream>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<MieruStream>>,
    dst: TargetAddr,
}

#[async_trait]
impl PacketConn for MieruUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut st = self.reader.lock().await;
        let mut lbuf = [0u8; 2];
        st.read_exact(&mut lbuf).await?;
        let plen = u16::from_be_bytes(lbuf) as usize;
        let mut payload = vec![0u8; plen];
        if plen > 0 {
            st.read_exact(&mut payload).await?;
        }
        Ok(Packet {
            src: Some(self.dst.clone()),
            dst: self.dst.clone(),
            payload: Bytes::from(payload),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let plen = u16::try_from(packet.payload.len())
            .map_err(|_| NebulaError::Protocol("Mieru UDP payload too large".into()))?;
        let mut frame = BytesMut::with_capacity(2 + packet.payload.len());
        frame.put_u16(plen);
        frame.put_slice(&packet.payload);
        let mut st = self.writer.lock().await;
        st.write_all(&frame).await?;
        st.flush().await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        let mut st = self.writer.lock().await;
        let _ = st.shutdown().await;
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
    async fn mieru_encrypted_mux_tcp_udp_and_bad_auth_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicU32::new(0));
        let ac_srv = Arc::clone(&accept_count);

        tokio::spawn(async move {
            let key = derive_mieru_key("alice", "pw-ok", current_slot());
            let cipher = Arc::new(ChaCha20Poly1305::new_from_slice(&key).unwrap());
            while let Ok((mut tcp, _)) = listener.accept().await {
                let c = Arc::clone(&cipher);
                let ac = Arc::clone(&ac_srv);
                tokio::spawn(async move {
                    ac.fetch_add(1, Ordering::SeqCst);
                    while let Ok(rec) = read_mieru_record(&mut tcp, &c).await {
                        match rec.proto {
                            PROTO_OPEN_SESSION_REQ => {
                                let resp = MieruRecord {
                                    proto: PROTO_OPEN_SESSION_RESP,
                                    session_id: rec.session_id,
                                    seq: 0,
                                    payload: Bytes::new(),
                                };
                                let bytes = encode_mieru_record(&c, &resp).unwrap();
                                if tcp.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                            PROTO_DATA_C2S => {
                                let echo = MieruRecord {
                                    proto: PROTO_DATA_S2C,
                                    session_id: rec.session_id,
                                    seq: rec.seq,
                                    payload: rec.payload,
                                };
                                let bytes = encode_mieru_record(&c, &echo).unwrap();
                                if tcp.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                            PROTO_CLOSE_SESSION_REQ => {}
                            _ => {}
                        }
                    }
                });
            }
        });

        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));
        let ob = MieruOutbound::new(
            "mieru",
            TargetAddr::from_socket_addr(addr),
            None,
            "alice".into(),
            "pw-ok".into(),
            "TCP".into(),
            "MULTIPLEXING_HIGH".into(),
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

        let mut s1 = ob.dial_tcp(&dst, &meta).await.unwrap();
        let mut s2 = ob.dial_tcp(&dst, &meta).await.unwrap();
        s1.write_all(b"mieru-1").await.unwrap();
        s2.write_all(b"mieru-2").await.unwrap();
        let mut b1 = [0u8; 7];
        let mut b2 = [0u8; 7];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"mieru-1");
        assert_eq!(&b2, b"mieru-2");

        let pc = ob.dial_udp(&dst, &meta).await.unwrap();
        pc.send_packet(Packet {
            src: None,
            dst: dst.clone(),
            payload: Bytes::from_static(b"mieru-udp"),
        })
        .await
        .unwrap();
        let got = pc.recv_packet().await.unwrap();
        assert_eq!(&got.payload[..], b"mieru-udp");
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);

        // Wrong password must fail auth and close stream.
        let bad = MieruOutbound::new(
            "mieru-bad",
            TargetAddr::from_socket_addr(addr),
            None,
            "alice".into(),
            "wrong".into(),
            "TCP".into(),
            "MULTIPLEXING_OFF".into(),
            true,
            dialer,
        );
        let mut sb = bad.dial_tcp(&dst, &meta).await.unwrap();
        let _ = sb.write_all(b"nope").await;
        let mut sink = [0u8; 4];
        assert!(sb.read_exact(&mut sink).await.is_err());
    }
}
