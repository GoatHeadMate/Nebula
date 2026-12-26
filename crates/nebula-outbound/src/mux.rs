//! `sing-mux` outbound wrapper multiplexing concurrent TCP & UDP streams over
//! pooled `smux` v2 sessions.
//!
//! Wire format per `sing-box` mux specification:
//! - Magic target host: `"sp.mux.sing-box.arpa"` (port `0`)
//! - Session header: `[version=1: u8][protocol=0 (smux): u8][padding=0: u8]`
//! - Per-stream request header: `[flags: u16 BE][socks5_addr(dst)]`
//!   - `flags = 0x0002`: TCP (`AddrParser`)
//!   - `flags = 0x0003`: UDP (`UDP | AddrParser`)

use std::sync::Arc;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use nebula_config::MuxConfig;
use nebula_core::{
    NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::{SmuxConfig, SmuxSession};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

use crate::uot::UotPacketConn;

/// Magic destination hostname identifying a `sing-mux` multiplexed carrier stream.
pub const SING_MUX_MAGIC_HOST: &str = "sp.mux.sing-box.arpa";

const MUX_FLAG_UDP: u16 = 0x0001;
const MUX_FLAG_ADDR_PARSER: u16 = 0x0002;

/// Outbound wrapper transparently multiplexing logical TCP and UDP sessions over `smux`.
pub struct MuxOutbound {
    inner: Arc<dyn Outbound>,
    cfg: MuxConfig,
    pool: Mutex<Vec<Arc<SmuxSession>>>,
}

impl MuxOutbound {
    /// Wraps `inner` with `sing-mux` (`smux` v2) session pooling.
    pub fn new(inner: Arc<dyn Outbound>, cfg: MuxConfig) -> Self {
        Self {
            inner,
            cfg,
            pool: Mutex::new(Vec::new()),
        }
    }

    async fn acquire_session(&self, meta: &SessionMetadata) -> Result<Arc<SmuxSession>> {
        let max_streams = self.cfg.max_streams;
        let max_conns = self.cfg.max_connections.max(1);
        {
            let mut guard = self.pool.lock().await;
            guard.retain(|s| !s.is_closed());
            if let Some(best) = guard
                .iter()
                .filter(|s| max_streams == 0 || s.active_streams() < max_streams)
                .min_by_key(|s| s.active_streams())
            {
                return Ok(Arc::clone(best));
            }
            if guard.len() >= max_conns
                && let Some(best) = guard.iter().min_by_key(|s| s.active_streams())
            {
                return Ok(Arc::clone(best));
            }
        }

        // Release pool lock while dialing new carrier stream so other sessions aren't serialized.
        let magic = TargetAddr::from_domain(SING_MUX_MAGIC_HOST, 0);
        let mut carrier = self.inner.dial_tcp(&magic, meta).await?;
        let pad_byte = u8::from(self.cfg.padding);
        // Header: version=1, protocol=0 (smux), padding_flag
        carrier.write_all(&[0x01, 0x00, pad_byte]).await?;
        carrier.flush().await?;

        let sess = SmuxSession::client(carrier, SmuxConfig::default());
        let mut guard = self.pool.lock().await;
        guard.retain(|s| !s.is_closed());
        if guard.len() >= max_conns
            && let Some(best) = guard.iter().min_by_key(|s| s.active_streams())
        {
            return Ok(Arc::clone(best));
        }
        guard.push(Arc::clone(&sess));
        Ok(sess)
    }
}

#[async_trait]
impl Outbound for MuxOutbound {
    fn tag(&self) -> &str {
        self.inner.tag()
    }

    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    fn supports_udp(&self) -> bool {
        true
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let sess = self.acquire_session(meta).await?;
        let mut stream = sess.open_stream().await?;
        let mut hdr = BytesMut::new();
        hdr.put_u16(MUX_FLAG_ADDR_PARSER);
        dst.encode_socks5(&mut hdr)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(Box::new(stream))
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        let sess = self.acquire_session(meta).await?;
        let mut stream = sess.open_stream().await?;
        let mut hdr = BytesMut::new();
        hdr.put_u16(MUX_FLAG_UDP | MUX_FLAG_ADDR_PARSER);
        dst.encode_socks5(&mut hdr)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        if stream_closed_check(&sess) {
            return Err(NebulaError::Closed("sing-mux session closed".into()));
        }
        Ok(Box::new(UotPacketConn::wrap_established(
            Box::new(stream),
            dst.clone(),
            false,
        )))
    }
}

fn stream_closed_check(sess: &SmuxSession) -> bool {
    sess.is_closed()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use nebula_core::{Network, Packet};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct MockCarrierOutbound {
        dials: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Outbound for MockCarrierOutbound {
        fn tag(&self) -> &str {
            "carrier"
        }
        fn kind(&self) -> &'static str {
            "mock"
        }
        fn supports_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(&self, dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
            assert_eq!(dst.as_domain(), Some(SING_MUX_MAGIC_HOST));
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let mut hdr = [0u8; 3];
                server.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], 0x01);
                assert_eq!(hdr[1], 0x00);
                let (_sess, mut rx) = SmuxSession::server(Box::new(server), SmuxConfig::default());
                while let Some(mut st) = rx.recv().await {
                    tokio::spawn(async move {
                        let mut fbuf = [0u8; 2];
                        if st.read_exact(&mut fbuf).await.is_err() {
                            return;
                        }
                        let flags = u16::from_be_bytes(fbuf);
                        let _dst = TargetAddr::decode_socks5(&mut st).await.unwrap();
                        if flags & MUX_FLAG_UDP != 0 {
                            let pc = UotPacketConn::wrap_established(Box::new(st), _dst, false);
                            while let Ok(pkt) = pc.recv_packet().await {
                                if pc.send_packet(pkt).await.is_err() {
                                    break;
                                }
                            }
                        } else {
                            let mut buf = [0u8; 1024];
                            while let Ok(n) = st.read(&mut buf).await {
                                if n == 0 || st.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            Ok(Box::new(client))
        }
        async fn dial_udp(
            &self,
            _dst: &TargetAddr,
            _meta: &SessionMetadata,
        ) -> Result<Box<dyn PacketConn>> {
            Err(NebulaError::Unsupported("mock carrier udp".into()))
        }
    }

    #[tokio::test]
    async fn sing_mux_multiplexes_tcp_and_udp_over_single_underlying_conn() {
        let dials = Arc::new(AtomicUsize::new(0));
        let mux = MuxOutbound::new(
            Arc::new(MockCarrierOutbound {
                dials: Arc::clone(&dials),
            }),
            MuxConfig {
                enabled: true,
                max_connections: 2,
                max_streams: 16,
                ..MuxConfig::default()
            },
        );
        let dst = TargetAddr::from_domain("echo.example.com", 443);
        let meta = SessionMetadata::new(
            "t",
            "t",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        );

        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(mux.dial_tcp(&dst, &meta).await.unwrap());
        }
        for (i, s) in streams.iter_mut().enumerate() {
            let msg = format!("mux-tcp-{i}");
            s.write_all(msg.as_bytes()).await.unwrap();
            let mut got = vec![0u8; msg.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg.as_bytes());
        }

        let pc = mux.dial_udp(&dst, &meta).await.unwrap();
        pc.send_packet(Packet {
            src: None,
            dst: dst.clone(),
            payload: Bytes::from_static(b"mux-udp-ok"),
        })
        .await
        .unwrap();
        let reply = pc.recv_packet().await.unwrap();
        assert_eq!(&reply.payload[..], b"mux-udp-ok");

        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "3 TCP + 1 UDP must share ONE underlying carrier connection"
        );
    }
}
