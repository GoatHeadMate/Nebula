//! Pure-Rust `xtaci/smux` v1/v2 stream multiplexer used by `sing-mux` and muxed outbounds.
//!
//! Frame format (little-endian):
//! - `version: u8` (`1` or `2`)
//! - `cmd: u8` (`0=SYN`, `1=FIN`, `2=PSH`, `3=NOP`, `4=UPD`)
//! - `length: u16 LE`
//! - `stream_id: u32 LE`
//! - `payload[length]`

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use nebula_core::{NebulaError, ProxyStream, Result};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const HEADER_LEN: usize = 8;
const CMD_SYN: u8 = 0;
const CMD_FIN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_NOP: u8 = 3;
const CMD_UPD: u8 = 4;

const DEFAULT_RECV_WINDOW: u32 = 256 * 1024;

/// Configuration for a [`SmuxSession`].
#[derive(Debug, Clone)]
pub struct SmuxConfig {
    /// Protocol version (`1` or `2`, default `2`).
    pub version: u8,
    /// Interval between outgoing `CMD_NOP` keepalive frames (0 disables).
    pub keepalive_interval: Duration,
    /// Maximum payload bytes per `CMD_PSH` frame.
    pub max_frame_size: usize,
}

impl Default for SmuxConfig {
    fn default() -> Self {
        Self {
            version: 2,
            keepalive_interval: Duration::from_secs(10),
            max_frame_size: 16 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
struct SmuxFrame {
    ver: u8,
    cmd: u8,
    sid: u32,
    payload: Bytes,
}

impl SmuxFrame {
    fn encode(&self) -> Vec<u8> {
        let len = self.payload.len().min(u16::MAX as usize);
        let mut out = Vec::with_capacity(HEADER_LEN + len);
        out.push(self.ver);
        out.push(self.cmd);
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.extend_from_slice(&self.sid.to_le_bytes());
        if len > 0 {
            out.extend_from_slice(&self.payload[..len]);
        }
        out
    }

    async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let mut hdr = [0u8; HEADER_LEN];
        reader.read_exact(&mut hdr).await?;
        let ver = hdr[0];
        let cmd = hdr[1];
        let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
        let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        Ok(Self {
            ver,
            cmd,
            sid,
            payload: Bytes::from(payload),
        })
    }
}

struct StreamEntry {
    tx: mpsc::Sender<Bytes>,
    consumed: u32,
}

/// Active multiplexed `smux` v1/v2 session sharing one underlying byte stream.
pub struct SmuxSession {
    version: u8,
    max_frame_size: usize,
    write_tx: mpsc::Sender<SmuxFrame>,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    alive: Arc<AtomicBool>,
    next_sid: AtomicU32,
    shutdown: Arc<tokio::sync::Notify>,
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        self.shutdown.notify_waiters();
    }
}

impl SmuxSession {
    /// Starts a client-side `smux` session allocating odd stream IDs (`1, 3, 5, ...`).
    pub fn client(stream: ProxyStream, cfg: SmuxConfig) -> Arc<Self> {
        let (sess, _rx) = Self::spawn(stream, cfg, 1, None);
        sess
    }

    /// Starts a server-side `smux` session allocating even stream IDs and returning accepted streams.
    pub fn server(stream: ProxyStream, cfg: SmuxConfig) -> (Arc<Self>, mpsc::Receiver<SmuxStream>) {
        let (accept_tx, accept_rx) = mpsc::channel(128);
        let (sess, _) = Self::spawn(stream, cfg, 2, Some(accept_tx));
        (sess, accept_rx)
    }

    fn spawn(
        stream: ProxyStream,
        cfg: SmuxConfig,
        initial_sid: u32,
        accept_tx: Option<mpsc::Sender<SmuxStream>>,
    ) -> (Arc<Self>, ()) {
        let ver = if cfg.version == 1 { 1 } else { 2 };
        let max_frame_size = cfg.max_frame_size.clamp(512, u16::MAX as usize);
        let (write_tx, mut write_rx) = mpsc::channel::<SmuxFrame>(512);
        let streams: Arc<Mutex<HashMap<u32, StreamEntry>>> = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));
        let shutdown = Arc::new(tokio::sync::Notify::new());

        let (mut rd, mut wr) = tokio::io::split(stream);
        let write_alive = Arc::clone(&alive);
        let write_streams = Arc::clone(&streams);
        let write_shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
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
            write_streams.lock().clear();
        });

        // Optional keepalive NOP sender (uses WeakSender so dropping SmuxSession terminates it)
        if !cfg.keepalive_interval.is_zero() {
            let ka_tx = write_tx.downgrade();
            let ka_alive = Arc::clone(&alive);
            let ka_shutdown = Arc::clone(&shutdown);
            let ka_interval = cfg.keepalive_interval;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(ka_interval);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = ka_shutdown.notified() => break,
                        _ = tick.tick() => {
                            if !ka_alive.load(Ordering::Relaxed) {
                                break;
                            }
                            let Some(tx) = ka_tx.upgrade() else { break };
                            let _ = tx.try_send(SmuxFrame {
                                ver,
                                cmd: CMD_NOP,
                                sid: 0,
                                payload: Bytes::new(),
                            });
                        }
                    }
                }
            });
        }

        // Background frame reader (uses WeakSender so channel closes cleanly on session drop)
        let read_streams = Arc::clone(&streams);
        let read_alive = Arc::clone(&alive);
        let read_tx_weak = write_tx.downgrade();
        let read_shutdown = Arc::clone(&shutdown);
        const MAX_SERVER_SMUX_STREAMS: usize = 1024;
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = read_shutdown.notified() => break,
                    res = SmuxFrame::read_from(&mut rd) => {
                        match res {
                            Ok(f) => f,
                            Err(_) => break,
                        }
                    }
                };
                match frame.cmd {
                    CMD_SYN => {
                        if let Some(ref acc) = accept_tx {
                            let Some(read_tx) = read_tx_weak.upgrade() else { break };
                            let (stx, srx) = mpsc::channel(64);
                            {
                                let mut guard = read_streams.lock();
                                if guard.len() >= MAX_SERVER_SMUX_STREAMS
                                    || guard.contains_key(&frame.sid)
                                {
                                    continue;
                                }
                                guard.insert(
                                    frame.sid,
                                    StreamEntry {
                                        tx: stx,
                                        consumed: 0,
                                    },
                                );
                            }
                            let smux_stream = SmuxStream {
                                ver,
                                sid: frame.sid,
                                max_frame_size,
                                write_tx: read_tx,
                                streams: Arc::clone(&read_streams),
                                rx: srx,
                                read_buf: BytesMut::new(),
                                closed: false,
                                reserve_fut: std::sync::Mutex::new(None),
                            };
                            if tokio::time::timeout(
                                std::time::Duration::from_secs(5),
                                acc.send(smux_stream),
                            )
                            .await
                            .is_err()
                            {
                                read_streams.lock().remove(&frame.sid);
                            }
                        }
                    }
                    CMD_PSH => {
                        let maybe_tx = read_streams.lock().get(&frame.sid).map(|e| e.tx.clone());
                        if let Some(tx) = maybe_tx {
                            let n = frame.payload.len() as u32;
                            // Avoid indefinite HOL deadlock when one logical stream stalls.
                            let delivered = match tx.try_send(frame.payload) {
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
                                read_streams.lock().remove(&frame.sid);
                                continue;
                            }
                            if ver == 2 {
                                let mut send_upd = None;
                                if let Some(entry) = read_streams.lock().get_mut(&frame.sid) {
                                    entry.consumed = entry.consumed.wrapping_add(n);
                                    if entry.consumed >= DEFAULT_RECV_WINDOW / 2 {
                                        let mut p = [0u8; 8];
                                        p[0..4].copy_from_slice(&entry.consumed.to_le_bytes());
                                        p[4..8].copy_from_slice(&DEFAULT_RECV_WINDOW.to_le_bytes());
                                        entry.consumed = 0;
                                        send_upd = Some(p);
                                    }
                                }
                                if let Some(p) = send_upd
                                    && let Some(read_tx) = read_tx_weak.upgrade()
                                {
                                    let _ = read_tx.try_send(SmuxFrame {
                                        ver,
                                        cmd: CMD_UPD,
                                        sid: frame.sid,
                                        payload: Bytes::copy_from_slice(&p),
                                    });
                                }
                            }
                        }
                    }
                    CMD_FIN => {
                        read_streams.lock().remove(&frame.sid);
                    }
                    CMD_NOP | CMD_UPD => {}
                    _ => {}
                }
            }
            read_alive.store(false, Ordering::Relaxed);
            read_streams.lock().clear();
        });

        let sess = Arc::new(Self {
            version: ver,
            max_frame_size,
            write_tx,
            streams,
            alive,
            next_sid: AtomicU32::new(initial_sid),
            shutdown,
        });
        (sess, ())
    }

    /// Opens a new bidirectional logical stream over this multiplexed session.
    pub async fn open_stream(&self) -> Result<SmuxStream> {
        if self.is_closed() {
            return Err(NebulaError::Closed("smux session closed".into()));
        }
        let sid = self.next_sid.fetch_add(2, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        self.streams
            .lock()
            .insert(sid, StreamEntry { tx, consumed: 0 });
        if self
            .write_tx
            .send(SmuxFrame {
                ver: self.version,
                cmd: CMD_SYN,
                sid,
                payload: Bytes::new(),
            })
            .await
            .is_err()
        {
            self.streams.lock().remove(&sid);
            return Err(NebulaError::Closed("smux session write closed".into()));
        }
        Ok(SmuxStream {
            ver: self.version,
            sid,
            max_frame_size: self.max_frame_size,
            write_tx: self.write_tx.clone(),
            streams: Arc::clone(&self.streams),
            rx,
            read_buf: BytesMut::new(),
            closed: false,
            reserve_fut: std::sync::Mutex::new(None),
        })
    }

    /// Returns `true` if the underlying session has terminated.
    pub fn is_closed(&self) -> bool {
        !self.alive.load(Ordering::Relaxed) || self.write_tx.is_closed()
    }

    /// Returns the number of currently active logical streams.
    pub fn active_streams(&self) -> usize {
        self.streams.lock().len()
    }

    /// Sends a keepalive `CMD_NOP` frame immediately.
    pub async fn send_nop(&self) -> Result<()> {
        self.write_tx
            .send(SmuxFrame {
                ver: self.version,
                cmd: CMD_NOP,
                sid: 0,
                payload: Bytes::new(),
            })
            .await
            .map_err(|_| NebulaError::Closed("smux session closed".into()))
    }
}

type SmuxPermitFuture = Pin<
    Box<
        dyn Future<
                Output = std::result::Result<
                    mpsc::OwnedPermit<SmuxFrame>,
                    mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

/// Logical bidirectional stream multiplexed inside a [`SmuxSession`].
pub struct SmuxStream {
    ver: u8,
    sid: u32,
    max_frame_size: usize,
    write_tx: mpsc::Sender<SmuxFrame>,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    rx: mpsc::Receiver<Bytes>,
    read_buf: BytesMut,
    closed: bool,
    reserve_fut: std::sync::Mutex<Option<SmuxPermitFuture>>,
}

impl Drop for SmuxStream {
    fn drop(&mut self) {
        self.streams.lock().remove(&self.sid);
        if !self.closed {
            let _ = self.write_tx.try_send(SmuxFrame {
                ver: self.ver,
                cmd: CMD_FIN,
                sid: self.sid,
                payload: Bytes::new(),
            });
        }
    }
}

impl AsyncRead for SmuxStream {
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

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed || this.write_tx.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "smux stream closed",
            )));
        }
        let len = buf.len().min(this.max_frame_size);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        if let Ok(permit) = this.write_tx.try_reserve() {
            permit.send(SmuxFrame {
                ver: this.ver,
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
                permit.send(SmuxFrame {
                    ver: this.ver,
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
                    "smux session closed",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Ok(()));
        }
        let fin = SmuxFrame {
            ver: this.ver,
            cmd: CMD_FIN,
            sid: this.sid,
            payload: Bytes::new(),
        };
        if let Ok(permit) = this.write_tx.clone().try_reserve_owned() {
            this.closed = true;
            permit.send(fin);
            return Poll::Ready(Ok(()));
        }
        let mut guard = this.reserve_fut.lock().unwrap_or_else(|e| e.into_inner());
        let tx_clone = this.write_tx.clone();
        let fut = guard.get_or_insert_with(|| Box::pin(tx_clone.reserve_owned()));
        match fut.as_mut().poll(cx) {
            Poll::Ready(Ok(permit)) => {
                *guard = None;
                this.closed = true;
                permit.send(fin);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                *guard = None;
                this.closed = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn smux_v2_concurrent_streams_64kb_and_nop_keepalive() {
        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let cfg = SmuxConfig {
            version: 2,
            keepalive_interval: Duration::from_secs(5),
            max_frame_size: 4096,
        };
        let client = SmuxSession::client(Box::new(c_io), cfg.clone());
        let (_server, mut accept_rx) = SmuxSession::server(Box::new(s_io), cfg);

        tokio::spawn(async move {
            while let Some(mut stream) = accept_rx.recv().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        client.send_nop().await.unwrap();

        let mut tasks = Vec::new();
        for idx in 0..4u8 {
            let cli = Arc::clone(&client);
            tasks.push(tokio::spawn(async move {
                let s = cli.open_stream().await.unwrap();
                let payload: Vec<u8> = (0..64 * 1024usize)
                    .map(|i| ((i + idx as usize * 17) % 251) as u8)
                    .collect();
                let (mut r, mut w) = tokio::io::split(s);
                let send_data = payload.clone();
                let writer = tokio::spawn(async move {
                    w.write_all(&send_data).await.unwrap();
                    w.flush().await.unwrap();
                    let _ = w.shutdown().await;
                });
                let mut got = vec![0u8; payload.len()];
                r.read_exact(&mut got).await.unwrap();
                writer.await.unwrap();
                assert_eq!(got, payload);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }
}
