//! Pure-Rust AnyTLS multiplexed padded TLS outbound client.
//!
//! Wire format per AnyTLS v1/v2 specification:
//! - Handshake header on new TLS stream: `sha256(password)[32] || padding_len(u16 BE) || padding`
//! - Frame header: `cmd: u8 | stream_id: u32 BE | length: u16 BE | payload[length]`
//! - Commands: `WASTE(0)`, `SYN(1)`, `PSH(2)`, `FIN(3)`, `SETTINGS(4)`,
//!   `SYNACK(7)`, `HEART_REQUEST(8)`, `HEART_RESPONSE(9)`, `SERVER_SETTINGS(10)`.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use nebula_config::TlsConfig;
use nebula_core::{
    NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::{Dialer, wrap_tls};

use crate::uot::{UOT_V2_MAGIC_HOST, UotPacketConn};
use parking_lot::Mutex;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQUEST: u8 = 8;
const CMD_HEART_RESPONSE: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

const MAX_FRAME_PAYLOAD: usize = 16 * 1024;
const FRAME_HEADER_LEN: usize = 7;

#[derive(Debug, Clone)]
struct AnyTlsFrame {
    cmd: u8,
    sid: u32,
    payload: Bytes,
}

impl AnyTlsFrame {
    fn encode(&self) -> Vec<u8> {
        let len = self.payload.len().min(u16::MAX as usize);
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + len);
        out.push(self.cmd);
        out.extend_from_slice(&self.sid.to_be_bytes());
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.payload[..len]);
        out
    }

    async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        reader.read_exact(&mut hdr).await?;
        let cmd = hdr[0];
        let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        Ok(Self {
            cmd,
            sid,
            payload: Bytes::from(payload),
        })
    }
}

struct PooledSession {
    write_tx: mpsc::Sender<AnyTlsFrame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    alive: Arc<AtomicBool>,
    next_sid: AtomicU32,
    last_used: Mutex<Instant>,
    shutdown: Arc<tokio::sync::Notify>,
}

impl Drop for PooledSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        self.shutdown.notify_waiters();
    }
}

impl PooledSession {
    fn is_usable(&self, idle_timeout: Duration) -> bool {
        if !self.alive.load(Ordering::Relaxed) || self.write_tx.is_closed() {
            return false;
        }
        if !idle_timeout.is_zero()
            && self.streams.lock().is_empty()
            && self.last_used.lock().elapsed() > idle_timeout
        {
            return false;
        }
        true
    }
}

fn build_auth_header(password_hash: &[u8; 32]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let pad_len = (rng.next_u32() as usize % 32) + 8;
    let mut pad = vec![0u8; pad_len];
    rng.fill_bytes(&mut pad);

    let mut hdr = Vec::with_capacity(32 + 2 + pad_len);
    hdr.extend_from_slice(password_hash);
    hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
    hdr.extend_from_slice(&pad);
    hdr
}

fn spawn_anytls_session(stream: ProxyStream, password_hash: [u8; 32]) -> Arc<PooledSession> {
    let (write_tx, mut write_rx) = mpsc::channel::<AnyTlsFrame>(256);
    let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let alive = Arc::new(AtomicBool::new(true));
    let shutdown = Arc::new(tokio::sync::Notify::new());

    let (mut rd, mut wr) = tokio::io::split(stream);
    let write_alive = Arc::clone(&alive);
    let write_shutdown = Arc::clone(&shutdown);
    let write_tx_pong = write_tx.downgrade();
    let read_streams = Arc::clone(&streams);
    let read_alive = Arc::clone(&alive);
    let read_shutdown = Arc::clone(&shutdown);

    let auth_hdr = build_auth_header(&password_hash);
    let settings = AnyTlsFrame {
        cmd: CMD_SETTINGS,
        sid: 0,
        payload: Bytes::from_static(b"v=2\nclient=nebula\npadding-md5=default\n"),
    };

    tokio::spawn(async move {
        if wr.write_all(&auth_hdr).await.is_err()
            || wr.write_all(&settings.encode()).await.is_err()
            || wr.flush().await.is_err()
        {
            write_alive.store(false, Ordering::Relaxed);
            return;
        }
        loop {
            tokio::select! {
                _ = write_shutdown.notified() => break,
                maybe_frame = write_rx.recv() => {
                    let Some(frame) = maybe_frame else { break };
                    let encoded = frame.encode();
                    if wr.write_all(&encoded).await.is_err() {
                        break;
                    }
                    if write_rx.is_empty() && wr.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
        write_alive.store(false, Ordering::Relaxed);
    });

    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                _ = read_shutdown.notified() => break,
                res = AnyTlsFrame::read_from(&mut rd) => {
                    match res {
                        Ok(f) => f,
                        Err(_) => break,
                    }
                }
            };
            match frame.cmd {
                CMD_WASTE | CMD_SERVER_SETTINGS | CMD_SYNACK | CMD_HEART_RESPONSE => {}
                CMD_HEART_REQUEST => {
                    if let Some(tx) = write_tx_pong.upgrade() {
                        let _ = tx.try_send(AnyTlsFrame {
                            cmd: CMD_HEART_RESPONSE,
                            sid: frame.sid,
                            payload: Bytes::new(),
                        });
                    } else {
                        break;
                    }
                }
                CMD_PSH => {
                    let tx = read_streams.lock().get(&frame.sid).cloned();
                    if let Some(tx) = tx {
                        let delivered = match tx.try_send(frame.payload) {
                            Ok(()) => true,
                            Err(mpsc::error::TrySendError::Full(p)) => tokio::time::timeout(
                                Duration::from_secs(5),
                                tx.send(p),
                            )
                            .await
                            .is_ok_and(|r| r.is_ok()),
                            Err(mpsc::error::TrySendError::Closed(_)) => false,
                        };
                        if !delivered {
                            read_streams.lock().remove(&frame.sid);
                        }
                    }
                }
                CMD_FIN => {
                    read_streams.lock().remove(&frame.sid);
                }
                _ => {}
            }
        }
        read_alive.store(false, Ordering::Relaxed);
        read_streams.lock().clear();
    });

    Arc::new(PooledSession {
        write_tx,
        streams,
        alive,
        next_sid: AtomicU32::new(1),
        last_used: Mutex::new(Instant::now()),
        shutdown,
    })
}

/// AnyTLS multiplexed TLS outbound.
pub struct AnyTlsOutbound {
    tag: String,
    server: TargetAddr,
    password_hash: [u8; 32],
    idle_timeout: Duration,
    #[allow(dead_code)]
    min_idle_session: usize,
    udp: bool,
    tls: TlsConfig,
    dialer: Arc<dyn Dialer>,
    pool: tokio::sync::Mutex<Option<Arc<PooledSession>>>,
}

impl AnyTlsOutbound {
    /// Creates a new AnyTLS outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        password: &str,
        idle_session_timeout_secs: u64,
        min_idle_session: usize,
        mut tls: TlsConfig,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        tls.enabled = true;
        let hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        Self {
            tag: tag.into(),
            server,
            password_hash: hash,
            idle_timeout: Duration::from_secs(idle_session_timeout_secs),
            min_idle_session,
            udp,
            tls,
            dialer,
            pool: tokio::sync::Mutex::new(None),
        }
    }

    async fn acquire_session(&self, meta: &SessionMetadata) -> Result<Arc<PooledSession>> {
        let mut guard = self.pool.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_usable(self.idle_timeout)
        {
            *existing.last_used.lock() = Instant::now();
            return Ok(Arc::clone(existing));
        }

        let tcp = self.dialer.dial_tcp(&self.server, meta).await?;
        let sni_fallback = self.server.host.to_string();
        let tls_stream = wrap_tls(tcp, &self.tls, &sni_fallback).await?;
        let session = spawn_anytls_session(tls_stream, self.password_hash);
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }
}

#[async_trait]
impl Outbound for AnyTlsOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "anytls"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let session = self.acquire_session(meta).await?;
        let sid = session.next_sid.fetch_add(1, Ordering::Relaxed);

        let (rx_tx, rx_rx) = mpsc::channel::<Bytes>(64);
        session.streams.lock().insert(sid, rx_tx);
        let stream_obj = AnyTlsStream {
            sid,
            write_tx: session.write_tx.clone(),
            streams: Arc::clone(&session.streams),
            rx: rx_rx,
            read_buf: BytesMut::new(),
            closed: false,
            reserve_fut: std::sync::Mutex::new(None),
        };

        // Send SYN frame, optional small WASTE padding, and SOCKS5 destination address.
        // `stream_obj`'s Drop removes `sid` automatically if any step errors or cancels.
        let mut addr_buf = BytesMut::new();
        dst.encode_socks5(&mut addr_buf)?;

        session
            .write_tx
            .send(AnyTlsFrame {
                cmd: CMD_SYN,
                sid,
                payload: Bytes::new(),
            })
            .await
            .map_err(|_| NebulaError::Closed("AnyTLS session write closed".into()))?;

        let waste_len = (rand::random::<u8>() % 24) as usize + 8;
        let mut waste = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut waste[..waste_len]);
        let _ = session
            .write_tx
            .send(AnyTlsFrame {
                cmd: CMD_WASTE,
                sid: 0,
                payload: Bytes::copy_from_slice(&waste[..waste_len]),
            })
            .await;

        session
            .write_tx
            .send(AnyTlsFrame {
                cmd: CMD_PSH,
                sid,
                payload: addr_buf.freeze(),
            })
            .await
            .map_err(|_| NebulaError::Closed("AnyTLS session write closed".into()))?;

        Ok(Box::new(stream_obj))
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on AnyTLS outbound".into(),
            ));
        }
        // Open a multiplexed stream addressed to UoT v2 magic destination over the pooled TLS session.
        let uot_target = TargetAddr::from_domain(UOT_V2_MAGIC_HOST, 0);
        let stream = self.dial_tcp(&uot_target, meta).await?;
        let pc = UotPacketConn::new_v2(stream, dst, false).await?;
        Ok(Box::new(pc))
    }
}

type AnyTlsPermitFuture = Pin<
    Box<
        dyn std::future::Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<AnyTlsFrame>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

struct AnyTlsStream {
    sid: u32,
    write_tx: mpsc::Sender<AnyTlsFrame>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: BytesMut,
    closed: bool,
    reserve_fut: std::sync::Mutex<Option<AnyTlsPermitFuture>>,
}

impl Drop for AnyTlsStream {
    fn drop(&mut self) {
        self.streams.lock().remove(&self.sid);
        if !self.closed {
            let _ = self.write_tx.try_send(AnyTlsFrame {
                cmd: CMD_FIN,
                sid: self.sid,
                payload: Bytes::new(),
            });
        }
    }
}

impl AsyncRead for AnyTlsStream {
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
                    self.read_buf.put_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for AnyTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed || this.write_tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            )));
        }
        let len = buf.len().min(MAX_FRAME_PAYLOAD);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        if let Ok(permit) = this.write_tx.try_reserve() {
            permit.send(AnyTlsFrame {
                cmd: CMD_PSH,
                sid: this.sid,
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
                permit.send(AnyTlsFrame {
                    cmd: CMD_PSH,
                    sid: this.sid,
                    payload: Bytes::copy_from_slice(&buf[..len]),
                });
                Poll::Ready(Ok(len))
            }
            Poll::Ready(Err(_)) => {
                *guard = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "AnyTLS session closed",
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
            let _ = self.write_tx.try_send(AnyTlsFrame {
                cmd: CMD_FIN,
                sid: self.sid,
                payload: Bytes::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use nebula_core::Network;
    use nebula_dns::{ensure_rustls_provider, ring_provider};
    use nebula_transport::DirectDialer;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    fn make_tls_acceptor() -> TlsAcceptor {
        ensure_rustls_provider();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    }

    #[tokio::test]
    async fn anytls_auth_padding_multiplexing_and_bad_password_rejection() {
        let acceptor = make_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_hash: [u8; 32] = Sha256::digest(b"anytls-secret").into();
        let accept_count = Arc::new(AtomicU32::new(0));
        let accept_count_srv = Arc::clone(&accept_count);

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acc = acceptor.clone();
                let count = Arc::clone(&accept_count_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let (mut rd, mut wr) = tokio::io::split(tls);
                    let mut hash = [0u8; 32];
                    if rd.read_exact(&mut hash).await.is_err() {
                        return;
                    }
                    if hash != expected_hash {
                        let _ = wr.shutdown().await;
                        return;
                    }
                    let mut pad_len_buf = [0u8; 2];
                    rd.read_exact(&mut pad_len_buf).await.unwrap();
                    let pad_len = u16::from_be_bytes(pad_len_buf) as usize;
                    let mut pad = vec![0u8; pad_len];
                    rd.read_exact(&mut pad).await.unwrap();

                    let mut addr_seen: HashMap<u32, bool> = HashMap::new();
                    let mut uot_sids: std::collections::HashSet<u32> =
                        std::collections::HashSet::new();
                    let mut uot_hdr_seen: std::collections::HashSet<u32> =
                        std::collections::HashSet::new();
                    while let Ok(frame) = AnyTlsFrame::read_from(&mut rd).await {
                        match frame.cmd {
                            CMD_SETTINGS | CMD_WASTE | CMD_HEART_RESPONSE => {}
                            CMD_SYN => {
                                addr_seen.insert(frame.sid, false);
                                // Emit a server WASTE frame to confirm client ignores padding.
                                let waste = AnyTlsFrame {
                                    cmd: CMD_WASTE,
                                    sid: 0,
                                    payload: Bytes::from_static(b"server-pad"),
                                };
                                let _ = wr.write_all(&waste.encode()).await;
                                let _ = wr.flush().await;
                            }
                            CMD_PSH => {
                                let seen = addr_seen.entry(frame.sid).or_insert(false);
                                if !*seen {
                                    let mut cur = std::io::Cursor::new(&frame.payload[..]);
                                    let target = TargetAddr::decode_socks5(&mut cur).await.unwrap();
                                    let consumed = cur.position() as usize;
                                    *seen = true;
                                    if target.as_domain() == Some(UOT_V2_MAGIC_HOST) {
                                        uot_sids.insert(frame.sid);
                                        if consumed < frame.payload.len() {
                                            uot_hdr_seen.insert(frame.sid);
                                        }
                                    } else if consumed < frame.payload.len() {
                                        let echo = AnyTlsFrame {
                                            cmd: CMD_PSH,
                                            sid: frame.sid,
                                            payload: frame.payload.slice(consumed..),
                                        };
                                        let _ = wr.write_all(&echo.encode()).await;
                                        let _ = wr.flush().await;
                                    }
                                } else if uot_sids.contains(&frame.sid)
                                    && uot_hdr_seen.insert(frame.sid)
                                {
                                    // Consume the 2-byte UoT v2 header ([is_connect=0][empty_addr=0]).
                                } else {
                                    let echo = AnyTlsFrame {
                                        cmd: CMD_PSH,
                                        sid: frame.sid,
                                        payload: frame.payload,
                                    };
                                    let _ = wr.write_all(&echo.encode()).await;
                                    let _ = wr.flush().await;
                                }
                            }
                            CMD_FIN => {
                                addr_seen.remove(&frame.sid);
                                uot_sids.remove(&frame.sid);
                                uot_hdr_seen.remove(&frame.sid);
                            }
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
        let ob = AnyTlsOutbound::new(
            "anytls",
            TargetAddr::from_socket_addr(addr),
            "anytls-secret",
            30,
            0,
            TlsConfig {
                enabled: true,
                server_name: Some("localhost".into()),
                insecure: true,
                ..TlsConfig::default()
            },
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

        // Two concurrent logical TCP streams + 1 UoT v2 UDP session multiplexed over ONE TLS connection.
        let mut s1 = ob.dial_tcp(&dst, &meta).await.unwrap();
        let mut s2 = ob.dial_tcp(&dst, &meta).await.unwrap();
        s1.write_all(b"stream-one").await.unwrap();
        s2.write_all(b"stream-two").await.unwrap();
        let mut b1 = [0u8; 10];
        let mut b2 = [0u8; 10];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"stream-one");
        assert_eq!(&b2, b"stream-two");

        let udp_pc = ob.dial_udp(&dst, &meta).await.unwrap();
        udp_pc
            .send_packet(nebula_core::Packet {
                src: None,
                dst: dst.clone(),
                payload: Bytes::from_static(b"anytls-uot-ok"),
            })
            .await
            .unwrap();
        let udp_reply = udp_pc.recv_packet().await.unwrap();
        assert_eq!(&udp_reply.payload[..], b"anytls-uot-ok");
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);

        // Wrong password must fail to echo data.
        let bad_ob = AnyTlsOutbound::new(
            "anytls-bad",
            TargetAddr::from_socket_addr(addr),
            "wrong-password",
            30,
            0,
            TlsConfig {
                enabled: true,
                server_name: Some("localhost".into()),
                insecure: true,
                ..TlsConfig::default()
            },
            true,
            dialer,
        );
        let mut sb = bad_ob.dial_tcp(&dst, &meta).await.unwrap();
        let _ = sb.write_all(b"secret").await;
        let mut sink = [0u8; 6];
        assert!(sb.read_exact(&mut sink).await.is_err());
    }
}
