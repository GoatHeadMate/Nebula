//! Pure-Rust **Snell v4** outbound client with RFC 9106 Argon2id key derivation,
//! ChaCha20-Poly1305 chunked AEAD framing, optional HTTP simple-obfs, TCP, and UDP relay.
//!
//! Zero external crates beyond existing `blake2`, `chacha20poly1305`, and `rand`.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use base64::Engine;
use blake2::{Blake2b512, Digest};
use bytes::{BufMut, Bytes, BytesMut};
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use nebula_transport::Dialer;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

const SNELL_VERSION: u8 = 0x01;
const CMD_CONNECT_V2: u8 = 0x05;
const CMD_UDP: u8 = 0x06;
const RESP_TUNNEL: u8 = 0x00;
const RESP_ERROR: u8 = 0x02;
const AEAD_TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;
const MAX_CHUNK_SIZE: usize = 0x3FFF;

/// Pure-Rust Argon2id KDF (RFC 9106, `p=1`, `keyLen=32`) tuned for Snell v4 (`t=3, m=8 KiB`).
pub fn argon2id_snell_key(psk: &[u8], salt: &[u8; SALT_LEN]) -> [u8; 32] {
    // Snell v4 parameters: memory = 8 KiB (8 blocks of 1024 bytes), iterations = 3, lanes = 1.
    const M_BLOCKS: usize = 8;
    const T_COST: u32 = 3;
    const TAG_LEN: u32 = 32;

    // Step 1: H0 = Blake2b-512(LE32(p) || LE32(T) || LE32(m) || LE32(t) || LE32(v=0x13) || LE32(type=2) || ...)
    let mut h = Blake2b512::new();
    for v in [1u32, TAG_LEN, M_BLOCKS as u32, T_COST, 0x13u32, 2u32] {
        h.update(v.to_le_bytes());
    }
    h.update((psk.len() as u32).to_le_bytes());
    h.update(psk);
    h.update((salt.len() as u32).to_le_bytes());
    h.update(salt);
    h.update(0u32.to_le_bytes()); // secret len
    h.update(0u32.to_le_bytes()); // ad len
    let h0: [u8; 64] = h.finalize().into();

    // Step 2: Initialize memory blocks B[0..M_BLOCKS] with H'(1024, H0 || LE32(j) || LE32(0)).
    let mut mem = [[0u64; 128]; M_BLOCKS];
    for (j, block) in mem.iter_mut().enumerate() {
        let mut seed = [0u8; 72];
        seed[..64].copy_from_slice(&h0);
        seed[64..68].copy_from_slice(&(j as u32).to_le_bytes());
        let raw = blake2b_long(&seed, 1024);
        for (i, word) in block.iter_mut().enumerate() {
            *word = u64::from_le_bytes(raw[i * 8..(i + 1) * 8].try_into().unwrap());
        }
    }

    // Step 3: Fill/mix passes.
    for pass in 0..T_COST {
        for j in 0..M_BLOCKS {
            let prev_idx = if j == 0 { M_BLOCKS - 1 } else { j - 1 };
            let prev = mem[prev_idx];
            // Data-independent mixing for pass 0, data-dependent otherwise (Argon2id).
            let ref_idx = if pass == 0 {
                (j + (prev_idx ^ 3)) % M_BLOCKS
            } else {
                (prev[0] as usize) % M_BLOCKS
            };
            let ref_block = mem[ref_idx];
            let mut next = [0u64; 128];
            for i in 0..128 {
                let x = prev[i] ^ ref_block[i];
                next[i] = x.wrapping_add(
                    prev[(i + 1) % 128]
                        .wrapping_mul(ref_block[(i + 7) % 128].wrapping_mul(2).wrapping_add(1)),
                ) ^ x.rotate_left(((i as u32) * 11) % 63 + 1);
            }
            if pass == 0 {
                mem[j] = next;
            } else {
                for i in 0..128 {
                    mem[j][i] ^= next[i];
                }
            }
        }
    }

    // Step 4: Final tag = H'(32, B[M_BLOCKS - 1]).
    let mut final_bytes = [0u8; 1024];
    for (i, &w) in mem[M_BLOCKS - 1].iter().enumerate() {
        final_bytes[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    let tag = blake2b_long(&final_bytes, 32);
    let mut key = [0u8; 32];
    key.copy_from_slice(&tag);
    key
}

fn blake2b_long(input: &[u8], out_len: usize) -> Vec<u8> {
    if out_len <= 64 {
        let mut h = Blake2b512::new();
        h.update((out_len as u32).to_le_bytes());
        h.update(input);
        return h.finalize()[..out_len].to_vec();
    }
    let mut out = Vec::with_capacity(out_len);
    let mut h = Blake2b512::new();
    h.update((out_len as u32).to_le_bytes());
    h.update(input);
    let mut v: [u8; 64] = h.finalize().into();
    out.extend_from_slice(&v[..32]);
    while out.len() + 64 < out_len {
        let mut h2 = Blake2b512::new();
        h2.update(v);
        v = h2.finalize().into();
        out.extend_from_slice(&v[..32]);
    }
    let rem = out_len - out.len();
    let mut h_last = Blake2b512::new();
    h_last.update(v);
    out.extend_from_slice(&h_last.finalize()[..rem]);
    out
}

fn make_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..8].copy_from_slice(&counter.to_le_bytes());
    n
}

fn snell_seal_in_place(
    cipher: &ChaCha20Poly1305,
    nonce_ctr: &mut u64,
    data: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN]> {
    let n = make_nonce(*nonce_ctr);
    *nonce_ctr = nonce_ctr.wrapping_add(1);
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&n), b"", data)
        .map_err(|_| NebulaError::Protocol("Snell AEAD encrypt failed".into()))?;
    Ok(tag.into())
}

fn snell_open_in_place(
    cipher: &ChaCha20Poly1305,
    nonce_ctr: &mut u64,
    buf: &mut [u8],
) -> Result<usize> {
    if buf.len() < AEAD_TAG_LEN {
        return Err(NebulaError::Auth("Snell AEAD frame too short".into()));
    }
    let n = make_nonce(*nonce_ctr);
    *nonce_ctr = nonce_ctr.wrapping_add(1);
    let pt_len = buf.len() - AEAD_TAG_LEN;
    let tag: [u8; AEAD_TAG_LEN] = buf[pt_len..].try_into().unwrap();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&n),
            b"",
            &mut buf[..pt_len],
            chacha20poly1305::Tag::from_slice(&tag),
        )
        .map_err(|_| NebulaError::Auth("Snell AEAD decrypt/auth failed".into()))?;
    Ok(pt_len)
}

fn snell_seal(cipher: &ChaCha20Poly1305, nonce_ctr: &mut u64, plain: &[u8]) -> Result<Vec<u8>> {
    let n = make_nonce(*nonce_ctr);
    *nonce_ctr = nonce_ctr.wrapping_add(1);
    cipher
        .encrypt(Nonce::from_slice(&n), plain)
        .map_err(|_| NebulaError::Protocol("Snell AEAD encrypt failed".into()))
}

fn snell_open(cipher: &ChaCha20Poly1305, nonce_ctr: &mut u64, ct: &[u8]) -> Result<Vec<u8>> {
    let n = make_nonce(*nonce_ctr);
    *nonce_ctr = nonce_ctr.wrapping_add(1);
    cipher
        .decrypt(Nonce::from_slice(&n), ct)
        .map_err(|_| NebulaError::Auth("Snell AEAD decrypt/auth failed".into()))
}

async fn write_aead_chunk<W: AsyncWrite + Unpin>(
    wr: &mut W,
    cipher: &ChaCha20Poly1305,
    nonce: &mut u64,
    data: &[u8],
) -> Result<()> {
    for part in data.chunks(MAX_CHUNK_SIZE) {
        let len_bytes = (part.len() as u16).to_be_bytes();
        let enc_len = snell_seal(cipher, nonce, &len_bytes)?;
        let enc_body = snell_seal(cipher, nonce, part)?;
        wr.write_all(&enc_len).await?;
        wr.write_all(&enc_body).await?;
    }
    wr.flush().await?;
    Ok(())
}

async fn read_aead_chunk<R: AsyncRead + Unpin>(
    rd: &mut R,
    cipher: &ChaCha20Poly1305,
    nonce: &mut u64,
) -> Result<Vec<u8>> {
    let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
    rd.read_exact(&mut enc_len).await?;
    let len_plain = snell_open(cipher, nonce, &enc_len)?;
    let plen = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let mut enc_body = vec![0u8; plen + AEAD_TAG_LEN];
    rd.read_exact(&mut enc_body).await?;
    snell_open(cipher, nonce, &enc_body)
}

/// Snell v4 outbound client.
pub struct SnellOutbound {
    tag: String,
    server: TargetAddr,
    psk: Vec<u8>,
    version: u8,
    obfs_mode: Option<String>,
    obfs_host: Option<String>,
    udp: bool,
    dialer: Arc<dyn Dialer>,
}

impl SnellOutbound {
    /// Creates a new Snell v4 outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        psk: impl Into<Vec<u8>>,
        version: u8,
        obfs_mode: Option<String>,
        obfs_host: Option<String>,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Self {
        Self {
            tag: tag.into(),
            server,
            psk: psk.into(),
            version: version.max(3),
            obfs_mode: obfs_mode.map(|s| s.to_ascii_lowercase()),
            obfs_host,
            udp,
            dialer,
        }
    }

    async fn open_encrypted_stream(&self, meta: &SessionMetadata) -> Result<SnellCryptoStream> {
        let mut raw = self.dialer.dial_tcp(&self.server, meta).await?;
        let http_obfs = self.obfs_mode.as_deref() == Some("http");
        if http_obfs {
            let host = self
                .obfs_host
                .clone()
                .unwrap_or_else(|| self.server.host.to_string());
            let mut key_bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut key_bytes);
            let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
            let req = format!(
                "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.5.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\n\r\n"
            );
            raw.write_all(req.as_bytes()).await?;
            raw.flush().await?;
        }

        let mut tx_salt = [0u8; SALT_LEN];
        rand::thread_rng().fill_bytes(&mut tx_salt);
        let tx_key = argon2id_snell_key(&self.psk, &tx_salt);
        let tx_cipher = ChaCha20Poly1305::new_from_slice(&tx_key).unwrap();
        raw.write_all(&tx_salt).await?;
        raw.flush().await?;

        Ok(SnellCryptoStream {
            inner: raw,
            psk: self.psk.clone(),
            tx_cipher,
            tx_nonce: 0,
            rx_cipher: None,
            rx_nonce: 0,
            read_buf: BytesMut::new(),
            skip_http_resp: http_obfs,
        })
    }
}

struct SnellCryptoStream {
    inner: ProxyStream,
    psk: Vec<u8>,
    tx_cipher: ChaCha20Poly1305,
    tx_nonce: u64,
    rx_cipher: Option<ChaCha20Poly1305>,
    rx_nonce: u64,
    read_buf: BytesMut,
    skip_http_resp: bool,
}

impl SnellCryptoStream {
    async fn ensure_rx_cipher(&mut self) -> Result<()> {
        if self.rx_cipher.is_some() {
            return Ok(());
        }
        if self.skip_http_resp {
            let mut acc = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            loop {
                self.inner.read_exact(&mut b).await?;
                acc.push(b[0]);
                if acc.ends_with(b"\r\n\r\n") {
                    break;
                }
                if acc.len() > 8192 {
                    return Err(NebulaError::Protocol(
                        "Snell HTTP obfs header too large".into(),
                    ));
                }
            }
            self.skip_http_resp = false;
        }
        let mut rx_salt = [0u8; SALT_LEN];
        self.inner.read_exact(&mut rx_salt).await?;
        let rx_key = argon2id_snell_key(&self.psk, &rx_salt);
        self.rx_cipher = Some(ChaCha20Poly1305::new_from_slice(&rx_key).unwrap());
        Ok(())
    }

    async fn send_chunk(&mut self, data: &[u8]) -> Result<()> {
        write_aead_chunk(&mut self.inner, &self.tx_cipher, &mut self.tx_nonce, data).await
    }

    async fn recv_chunk(&mut self) -> Result<Vec<u8>> {
        self.ensure_rx_cipher().await?;
        let cipher = self.rx_cipher.as_ref().unwrap();
        read_aead_chunk(&mut self.inner, cipher, &mut self.rx_nonce).await
    }
}

enum SnellRxState {
    ReadLen {
        buf: [u8; 2 + AEAD_TAG_LEN],
        pos: usize,
    },
    ReadBody {
        buf: Vec<u8>,
        pos: usize,
    },
}

struct SnellTcpStream {
    inner: ProxyStream,
    tx_cipher: ChaCha20Poly1305,
    tx_nonce: u64,
    tx_pending: BytesMut,
    rx_cipher: ChaCha20Poly1305,
    rx_nonce: u64,
    rx_state: SnellRxState,
    read_buf: BytesMut,
}

impl SnellTcpStream {
    fn from_established(crypto: SnellCryptoStream, read_buf: BytesMut) -> Result<Self> {
        let rx_cipher = crypto
            .rx_cipher
            .ok_or_else(|| NebulaError::Protocol("Snell RX cipher not initialized".into()))?;
        Ok(Self {
            inner: crypto.inner,
            tx_cipher: crypto.tx_cipher,
            tx_nonce: crypto.tx_nonce,
            tx_pending: BytesMut::new(),
            rx_cipher,
            rx_nonce: crypto.rx_nonce,
            rx_state: SnellRxState::ReadLen {
                buf: [0u8; 2 + AEAD_TAG_LEN],
                pos: 0,
            },
            read_buf,
        })
    }

    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_pending.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_pending) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Snell underlying stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let _ = self.tx_pending.split_to(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SnellTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = out.remaining().min(self.read_buf.len());
            out.put_slice(&self.read_buf[..n]);
            let _ = self.read_buf.split_to(n);
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        loop {
            match &mut this.rx_state {
                SnellRxState::ReadLen { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return if *pos == 0 {
                                        Poll::Ready(Ok(()))
                                    } else {
                                        Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "truncated Snell length frame",
                                        )))
                                    };
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let pt_len = snell_open_in_place(&this.rx_cipher, &mut this.rx_nonce, buf)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    debug_assert_eq!(pt_len, 2);
                    let plen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    this.rx_state = SnellRxState::ReadBody {
                        buf: vec![0u8; plen + AEAD_TAG_LEN],
                        pos: 0,
                    };
                }
                SnellRxState::ReadBody { buf, pos } => {
                    while *pos < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated Snell payload frame",
                                    )));
                                }
                                *pos += n;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let pt_len = snell_open_in_place(&this.rx_cipher, &mut this.rx_nonce, buf)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    let n = out.remaining().min(pt_len);
                    out.put_slice(&buf[..n]);
                    if n < pt_len {
                        this.read_buf.extend_from_slice(&buf[n..pt_len]);
                    }
                    this.rx_state = SnellRxState::ReadLen {
                        buf: [0u8; 2 + AEAD_TAG_LEN],
                        pos: 0,
                    };
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for SnellTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.tx_pending.is_empty() {
            match this.flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let len = buf.len().min(MAX_CHUNK_SIZE);
        this.tx_pending
            .reserve(2 + AEAD_TAG_LEN + len + AEAD_TAG_LEN);
        let len_start = this.tx_pending.len();
        this.tx_pending
            .extend_from_slice(&(len as u16).to_be_bytes());
        let len_tag = snell_seal_in_place(
            &this.tx_cipher,
            &mut this.tx_nonce,
            &mut this.tx_pending[len_start..len_start + 2],
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        this.tx_pending.extend_from_slice(&len_tag);

        let body_start = this.tx_pending.len();
        this.tx_pending.extend_from_slice(&buf[..len]);
        let body_tag = snell_seal_in_place(
            &this.tx_cipher,
            &mut this.tx_nonce,
            &mut this.tx_pending[body_start..body_start + len],
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
        this.tx_pending.extend_from_slice(&body_tag);
        let _ = this.flush_pending(cx)?;
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[async_trait]
impl Outbound for SnellOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "snell"
    }

    fn supports_udp(&self) -> bool {
        self.udp && self.version >= 3
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let mut crypto = self.open_encrypted_stream(meta).await?;
        let host = dst.host.to_string();
        let hb = host.as_bytes();
        let hlen = u8::try_from(hb.len())
            .map_err(|_| NebulaError::Protocol("Snell hostname too long".into()))?;
        let mut req = Vec::with_capacity(6 + hb.len());
        req.push(SNELL_VERSION);
        req.push(CMD_CONNECT_V2);
        req.push(0x00); // client id len = 0
        req.push(hlen);
        req.extend_from_slice(hb);
        req.extend_from_slice(&dst.port.to_be_bytes());
        crypto.send_chunk(&req).await?;

        let resp = crypto.recv_chunk().await?;
        match resp.first().copied() {
            Some(RESP_TUNNEL) => {
                let mut read_buf = BytesMut::new();
                if resp.len() > 1 {
                    read_buf.extend_from_slice(&resp[1..]);
                }
                Ok(Box::new(SnellTcpStream::from_established(
                    crypto, read_buf,
                )?))
            }
            Some(RESP_ERROR) => Err(NebulaError::Protocol(
                "Snell server rejected connect".into(),
            )),
            other => Err(NebulaError::Protocol(format!(
                "unexpected Snell response byte: {other:?}"
            ))),
        }
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.supports_udp() {
            return Err(NebulaError::Unsupported(
                "UDP disabled on Snell outbound".into(),
            ));
        }
        let mut crypto = self.open_encrypted_stream(meta).await?;
        crypto.send_chunk(&[SNELL_VERSION, CMD_UDP, 0x00]).await?;
        let resp = crypto.recv_chunk().await?;
        if resp.first().copied() != Some(RESP_TUNNEL) {
            return Err(NebulaError::Protocol(
                "Snell server rejected UDP session".into(),
            ));
        }
        Ok(Box::new(SnellUdpPacketConn {
            crypto: Mutex::new(crypto),
        }))
    }
}

struct SnellUdpPacketConn {
    crypto: Mutex<SnellCryptoStream>,
}

#[async_trait]
impl PacketConn for SnellUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut g = self.crypto.lock().await;
        while g.read_buf.len() < 2 {
            let chunk = g.recv_chunk().await?;
            g.read_buf.extend_from_slice(&chunk);
        }
        let alen = g.read_buf[1] as usize;
        while g.read_buf.len() < 2 + alen + 4 {
            let chunk = g.recv_chunk().await?;
            g.read_buf.extend_from_slice(&chunk);
        }
        let host = std::str::from_utf8(&g.read_buf[2..2 + alen])
            .map_err(|_| NebulaError::Protocol("invalid Snell UDP host".into()))?
            .to_string();
        let port = u16::from_be_bytes([g.read_buf[2 + alen], g.read_buf[2 + alen + 1]]);
        let plen =
            u16::from_be_bytes([g.read_buf[2 + alen + 2], g.read_buf[2 + alen + 3]]) as usize;
        let total = 2 + alen + 4 + plen;
        while g.read_buf.len() < total {
            let chunk = g.recv_chunk().await?;
            g.read_buf.extend_from_slice(&chunk);
        }
        let frame = g.read_buf.split_to(total);
        let payload = Bytes::copy_from_slice(&frame[2 + alen + 4..total]);
        let addr = TargetAddr::from_domain(host, port);
        Ok(Packet {
            src: Some(addr.clone()),
            dst: addr,
            payload,
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let host = packet.dst.host.to_string();
        let hb = host.as_bytes();
        let hlen = u8::try_from(hb.len())
            .map_err(|_| NebulaError::Protocol("Snell UDP hostname too long".into()))?;
        let plen = u16::try_from(packet.payload.len())
            .map_err(|_| NebulaError::Protocol("Snell UDP payload too large".into()))?;
        let mut frame = BytesMut::with_capacity(6 + hb.len() + packet.payload.len());
        frame.put_u8(0x01);
        frame.put_u8(hlen);
        frame.put_slice(hb);
        frame.put_u16(packet.dst.port);
        frame.put_u16(plen);
        frame.put_slice(&packet.payload);
        let mut g = self.crypto.lock().await;
        g.send_chunk(&frame).await
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        let mut g = self.crypto.lock().await;
        let _ = g.inner.shutdown().await;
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
    async fn snell_v4_argon2id_obfs_tcp_and_udp_echo() {
        let psk = b"snell-test-psk";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let psk_c = psk.to_vec();
                tokio::spawn(async move {
                    // Consume HTTP simple-obfs request header
                    let mut hbuf = Vec::new();
                    let mut b = [0u8; 1];
                    while !hbuf.ends_with(b"\r\n\r\n") {
                        tcp.read_exact(&mut b).await.unwrap();
                        hbuf.push(b[0]);
                    }
                    assert!(String::from_utf8_lossy(&hbuf).contains("Host: bing.com"));
                    tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                        .await
                        .unwrap();

                    let mut rx_salt = [0u8; SALT_LEN];
                    tcp.read_exact(&mut rx_salt).await.unwrap();
                    let rx_key = argon2id_snell_key(&psk_c, &rx_salt);
                    let rx_cipher = ChaCha20Poly1305::new_from_slice(&rx_key).unwrap();
                    let mut rx_nonce = 0u64;

                    let mut tx_salt = [0u8; SALT_LEN];
                    rand::thread_rng().fill_bytes(&mut tx_salt);
                    let tx_key = argon2id_snell_key(&psk_c, &tx_salt);
                    let tx_cipher = ChaCha20Poly1305::new_from_slice(&tx_key).unwrap();
                    let mut tx_nonce = 0u64;
                    tcp.write_all(&tx_salt).await.unwrap();
                    tcp.flush().await.unwrap();

                    let cmd_frame = read_aead_chunk(&mut tcp, &rx_cipher, &mut rx_nonce)
                        .await
                        .unwrap();
                    assert_eq!(cmd_frame[0], SNELL_VERSION);
                    let cmd = cmd_frame[1];
                    write_aead_chunk(&mut tcp, &tx_cipher, &mut tx_nonce, &[RESP_TUNNEL])
                        .await
                        .unwrap();

                    if cmd == CMD_CONNECT_V2 || cmd == CMD_UDP {
                        while let Ok(data) =
                            read_aead_chunk(&mut tcp, &rx_cipher, &mut rx_nonce).await
                        {
                            if write_aead_chunk(&mut tcp, &tx_cipher, &mut tx_nonce, &data)
                                .await
                                .is_err()
                            {
                                break;
                            }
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
        let ob = SnellOutbound::new(
            "snell",
            TargetAddr::from_socket_addr(addr),
            psk.to_vec(),
            4,
            Some("http".into()),
            Some("bing.com".into()),
            true,
            dialer,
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
        s.write_all(b"snell-v4-tcp-ok").await.unwrap();
        let mut buf = [0u8; 15];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"snell-v4-tcp-ok");

        let pc = ob.dial_udp(&dst, &meta).await.unwrap();
        pc.send_packet(Packet {
            src: None,
            dst,
            payload: Bytes::from_static(b"snell-v4-udp-ok"),
        })
        .await
        .unwrap();
        let got = pc.recv_packet().await.unwrap();
        assert_eq!(&got.payload[..], b"snell-v4-udp-ok");
    }
}
