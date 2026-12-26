//! Shadowsocks classic AEAD and Shadowsocks-2022 (SIP022) outbound implementation.

use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, generic_array::GenericArray};
use aes::{Aes128, Aes256};
use async_trait::async_trait;
use base64::Engine;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use nebula_core::{
    NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
    UdpBufPool,
};
use nebula_transport::{Dialer, bind_udp_socket_for};
use rand::RngCore;
use ring::aead::{self as ring_aead, Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use sha1::Sha1;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;

const MAX_CHUNK_LEN: usize = 0x3FFF;
const TAG_LEN: usize = 16;

/// Supported Shadowsocks AEAD and SIP022 ciphers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsCipher {
    /// Classic `aes-128-gcm`.
    Aes128Gcm,
    /// Classic `aes-256-gcm`.
    Aes256Gcm,
    /// Classic `chacha20-ietf-poly1305`.
    ChaCha20Poly1305,
    /// SIP022 `2022-blake3-aes-128-gcm`.
    Ss2022Aes128Gcm,
    /// SIP022 `2022-blake3-aes-256-gcm`.
    Ss2022Aes256Gcm,
    /// SIP022 `2022-blake3-chacha20-poly1305`.
    Ss2022ChaCha20Poly1305,
}

impl SsCipher {
    /// Parses a Shadowsocks method string.
    pub fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            other => Err(NebulaError::Config(format!(
                "unsupported Shadowsocks method '{other}'"
            ))),
        }
    }

    /// Returns the master/subkey/salt byte length.
    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022ChaCha20Poly1305 => 32,
        }
    }

    /// Returns `true` if this is a SIP022 Shadowsocks-2022 cipher.
    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    /// Returns the canonical method name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-ietf-poly1305",
            Self::Ss2022Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Ss2022Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Ss2022ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }
}

/// Derives classic Shadowsocks master key via iterative MD5 (`EVP_BytesToKey`).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        if !prev.is_empty() {
            h.update(&prev);
        }
        h.update(password);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn derive_subkey(cipher: SsCipher, master_key: &[u8], salt: &[u8]) -> Result<Vec<u8>> {
    if cipher.is_2022() {
        let mut material = Vec::with_capacity(master_key.len() + salt.len());
        material.extend_from_slice(master_key);
        material.extend_from_slice(salt);
        let derived = blake3::derive_key("shadowsocks 2022 session subkey", &material);
        Ok(derived[..cipher.key_len()].to_vec())
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut out = vec![0u8; cipher.key_len()];
        hk.expand(b"ss-subkey", &mut out)
            .map_err(|_| NebulaError::Protocol("HKDF-SHA1 ss-subkey failed".into()))?;
        Ok(out)
    }
}

struct AeadBox {
    key: LessSafeKey,
}

impl AeadBox {
    fn new(cipher: SsCipher, key: &[u8]) -> Result<Self> {
        let alg = match cipher {
            SsCipher::Aes128Gcm | SsCipher::Ss2022Aes128Gcm => &ring_aead::AES_128_GCM,
            SsCipher::Aes256Gcm | SsCipher::Ss2022Aes256Gcm => &ring_aead::AES_256_GCM,
            SsCipher::ChaCha20Poly1305 | SsCipher::Ss2022ChaCha20Poly1305 => {
                &ring_aead::CHACHA20_POLY1305
            }
        };
        let unbound = UnboundKey::new(alg, key)
            .map_err(|_| NebulaError::Config("invalid Shadowsocks AEAD key length".into()))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
        })
    }

    fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        self.key
            .seal_in_place_append_tag(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut out,
            )
            .map_err(|_| NebulaError::Protocol("Shadowsocks AEAD encrypt failed".into()))?;
        Ok(out)
    }

    fn decrypt(&self, nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        let pt_len = self
            .key
            .open_in_place(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                &mut buf,
            )
            .map_err(|_| NebulaError::Protocol("Shadowsocks AEAD decrypt failed".into()))?
            .len();
        buf.truncate(pt_len);
        Ok(buf)
    }

    #[inline]
    fn encrypt_in_place(&self, nonce: &[u8; 12], buf: &mut [u8]) -> Result<[u8; TAG_LEN]> {
        let tag = self
            .key
            .seal_in_place_separate_tag(RingNonce::assume_unique_for_key(*nonce), Aad::empty(), buf)
            .map_err(|_| NebulaError::Protocol("Shadowsocks AEAD encrypt failed".into()))?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    #[inline]
    fn decrypt_in_place_with_tag(&self, nonce: &[u8; 12], ct_and_tag: &mut [u8]) -> Result<usize> {
        let pt = self
            .key
            .open_in_place(
                RingNonce::assume_unique_for_key(*nonce),
                Aad::empty(),
                ct_and_tag,
            )
            .map_err(|_| NebulaError::Protocol("Shadowsocks AEAD decrypt failed".into()))?;
        Ok(pt.len())
    }
}

fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
}

fn unix_ts_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn aes_ecb_encrypt_block(cipher: SsCipher, key: &[u8], block: &[u8; 16]) -> Result<[u8; 16]> {
    let mut out = *block;
    match cipher {
        SsCipher::Ss2022Aes128Gcm => {
            let c = Aes128::new(GenericArray::from_slice(key));
            c.encrypt_block(GenericArray::from_mut_slice(&mut out));
        }
        SsCipher::Ss2022Aes256Gcm => {
            let c = Aes256::new(GenericArray::from_slice(key));
            c.encrypt_block(GenericArray::from_mut_slice(&mut out));
        }
        _ => {
            return Err(NebulaError::Internal(
                "ECB only valid for SS-2022 AES".into(),
            ));
        }
    }
    Ok(out)
}

#[cfg(test)]
fn aes_ecb_decrypt_block(cipher: SsCipher, key: &[u8], block: &[u8; 16]) -> Result<[u8; 16]> {
    let mut out = *block;
    match cipher {
        SsCipher::Ss2022Aes128Gcm => {
            let c = Aes128::new(GenericArray::from_slice(key));
            c.decrypt_block(GenericArray::from_mut_slice(&mut out));
        }
        SsCipher::Ss2022Aes256Gcm => {
            let c = Aes256::new(GenericArray::from_slice(key));
            c.decrypt_block(GenericArray::from_mut_slice(&mut out));
        }
        _ => {
            return Err(NebulaError::Internal(
                "ECB only valid for SS-2022 AES".into(),
            ));
        }
    }
    Ok(out)
}

/// Shadowsocks AEAD and Shadowsocks-2022 outbound.
pub struct ShadowsocksOutbound {
    tag: String,
    server: TargetAddr,
    cipher: SsCipher,
    master_key: Vec<u8>,
    udp: bool,
    dialer: Arc<dyn Dialer>,
}

impl ShadowsocksOutbound {
    /// Creates a new Shadowsocks outbound, validating method and key/PSK length.
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        method: &str,
        password: &str,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self> {
        let cipher = SsCipher::parse(method)?;
        let master_key = if cipher.is_2022() {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(password.trim())
                .map_err(|e| NebulaError::Config(format!("invalid SS-2022 base64 key: {e}")))?;
            if decoded.len() != cipher.key_len() {
                return Err(NebulaError::Config(format!(
                    "SS-2022 method '{}' requires {} byte key, got {}",
                    cipher.name(),
                    cipher.key_len(),
                    decoded.len()
                )));
            }
            decoded
        } else {
            evp_bytes_to_key(password.as_bytes(), cipher.key_len())
        };

        Ok(Self {
            tag: tag.into(),
            server,
            cipher,
            master_key,
            udp,
            dialer,
        })
    }
}

#[async_trait]
impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "shadowsocks"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let mut stream = self.dialer.dial_tcp(&self.server, meta).await?;
        let key_len = self.cipher.key_len();
        let mut req_salt = vec![0u8; key_len];
        rand::thread_rng().fill_bytes(&mut req_salt);
        let write_subkey = derive_subkey(self.cipher, &self.master_key, &req_salt)?;
        let write_aead = AeadBox::new(self.cipher, &write_subkey)?;
        let mut write_nonce = [0u8; 12];

        let mut addr_buf = BytesMut::with_capacity(64);
        dst.encode_socks5(&mut addr_buf)?;

        if self.cipher.is_2022() {
            let mut var_header = BytesMut::with_capacity(addr_buf.len() + 16);
            var_header.extend_from_slice(&addr_buf);
            let pad_len = (rand::random::<u8>() % 16) as usize;
            var_header.put_u16(pad_len as u16);
            if pad_len > 0 {
                let mut pad = vec![0u8; pad_len];
                rand::thread_rng().fill_bytes(&mut pad);
                var_header.extend_from_slice(&pad);
            }

            let mut fixed_header = [0u8; 11];
            fixed_header[0] = 0x00; // client stream header type
            fixed_header[1..9].copy_from_slice(&unix_ts_secs().to_be_bytes());
            fixed_header[9..11].copy_from_slice(&(var_header.len() as u16).to_be_bytes());

            let ct_fixed = write_aead.encrypt(&write_nonce, &fixed_header)?;
            inc_nonce_le(&mut write_nonce);
            let ct_var = write_aead.encrypt(&write_nonce, &var_header)?;
            inc_nonce_le(&mut write_nonce);

            stream.write_all(&req_salt).await?;
            stream.write_all(&ct_fixed).await?;
            stream.write_all(&ct_var).await?;
            stream.flush().await?;
        } else {
            stream.write_all(&req_salt).await?;
            let ct_len =
                write_aead.encrypt(&write_nonce, &(addr_buf.len() as u16).to_be_bytes())?;
            inc_nonce_le(&mut write_nonce);
            let ct_addr = write_aead.encrypt(&write_nonce, &addr_buf)?;
            inc_nonce_le(&mut write_nonce);
            stream.write_all(&ct_len).await?;
            stream.write_all(&ct_addr).await?;
            stream.flush().await?;
        }

        Ok(Box::new(SsTcpStream {
            inner: stream,
            cipher: self.cipher,
            master_key: self.master_key.clone(),
            req_salt: self.cipher.is_2022().then_some(req_salt),
            write_aead,
            write_nonce,
            read_aead: None,
            read_nonce: [0u8; 12],
            raw_in: BytesMut::with_capacity(8192),
            plain_in: BytesMut::with_capacity(8192),
            write_buf: BytesMut::new(),
            pending_chunk_len: None,
            ss2022_resp_header_done: !self.cipher.is_2022(),
        }))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on Shadowsocks outbound".into(),
            ));
        }
        let server_addr = resolve_socket_addr(&self.server).await?;
        let sock = bind_udp_socket_for(Some(server_addr.ip()), server_addr.is_ipv6(), None, None)?;
        sock.connect(server_addr).await?;

        Ok(Box::new(SsUdpPacketConn {
            socket: Arc::new(sock),
            cipher: self.cipher,
            master_key: self.master_key.clone(),
            session_id: rand::random::<u64>(),
            packet_id: AtomicU64::new(0),
        }))
    }
}

struct SsTcpStream {
    inner: ProxyStream,
    cipher: SsCipher,
    master_key: Vec<u8>,
    req_salt: Option<Vec<u8>>,
    write_aead: AeadBox,
    write_nonce: [u8; 12],
    read_aead: Option<AeadBox>,
    read_nonce: [u8; 12],
    raw_in: BytesMut,
    plain_in: BytesMut,
    write_buf: BytesMut,
    pending_chunk_len: Option<usize>,
    ss2022_resp_header_done: bool,
}

impl SsTcpStream {
    fn drain_incoming(&mut self) -> io::Result<()> {
        let key_len = self.cipher.key_len();
        if self.read_aead.is_none() {
            if self.raw_in.len() < key_len {
                return Ok(());
            }
            let salt = self.raw_in.split_to(key_len);
            let subkey = derive_subkey(self.cipher, &self.master_key, &salt)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let aead = AeadBox::new(self.cipher, &subkey)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            self.read_aead = Some(aead);
        }

        if !self.ss2022_resp_header_done {
            let fixed_len = 1 + 8 + key_len + 2;
            if self.raw_in.len() < fixed_len + TAG_LEN {
                return Ok(());
            }
            let ct = self.raw_in.split_to(fixed_len + TAG_LEN);
            let aead = self.read_aead.as_ref().unwrap();
            let plain = aead.decrypt(&self.read_nonce, &ct).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 resp header decrypt failed",
                )
            })?;
            inc_nonce_le(&mut self.read_nonce);
            if plain[0] != 0x01 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SS-2022 resp type",
                ));
            }
            if let Some(expected_salt) = &self.req_salt
                && &plain[9..9 + key_len] != expected_salt.as_slice()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 resp salt mismatch",
                ));
            }
            let init_len = u16::from_be_bytes([plain[9 + key_len], plain[10 + key_len]]) as usize;
            self.ss2022_resp_header_done = true;
            if init_len > 0 {
                self.pending_chunk_len = Some(init_len);
            }
        }

        let aead = self.read_aead.as_ref().unwrap();
        loop {
            let chunk_len = match self.pending_chunk_len {
                Some(l) => l,
                None => {
                    if self.raw_in.len() < 2 + TAG_LEN {
                        break;
                    }
                    let mut ct_len = self.raw_in.split_to(2 + TAG_LEN);
                    aead.decrypt_in_place_with_tag(&self.read_nonce, &mut ct_len)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS chunk len decrypt failed",
                            )
                        })?;
                    inc_nonce_le(&mut self.read_nonce);
                    let l = (u16::from_be_bytes([ct_len[0], ct_len[1]]) as usize) & MAX_CHUNK_LEN;
                    self.pending_chunk_len = Some(l);
                    l
                }
            };
            if self.raw_in.len() < chunk_len + TAG_LEN {
                break;
            }
            let mut ct_body = self.raw_in.split_to(chunk_len + TAG_LEN);
            aead.decrypt_in_place_with_tag(&self.read_nonce, &mut ct_body)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "SS chunk body decrypt failed")
                })?;
            inc_nonce_le(&mut self.read_nonce);
            ct_body.truncate(chunk_len);
            if self.plain_in.is_empty() {
                self.plain_in = ct_body;
            } else {
                self.plain_in.extend_from_slice(&ct_body);
            }
            self.pending_chunk_len = None;
        }
        if self.raw_in.is_empty() && self.raw_in.capacity() > 64 * 1024 {
            self.raw_in = BytesMut::new();
        }
        Ok(())
    }
}

impl AsyncRead for SsTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.plain_in.is_empty() {
                let n = buf.remaining().min(self.plain_in.len());
                buf.put_slice(&self.plain_in[..n]);
                self.plain_in.advance(n);
                if self.plain_in.is_empty() && self.plain_in.capacity() > 0 {
                    // Drop refcount sharing with raw_in so raw_in can reclaim front space in place.
                    self.plain_in = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }
            self.drain_incoming()?;
            if !self.plain_in.is_empty() {
                continue;
            }

            let read_res = {
                let mut tmp = nebula_core::buffer::checkout_scratch(32 * 1024);
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n > 0 {
                            self.raw_in.extend_from_slice(rbuf.filled());
                        }
                        Poll::Ready(Ok(n))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            };
            match read_res {
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(_)) => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SsTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let n = buf.len().min(MAX_CHUNK_LEN);
        this.write_buf.reserve(2 + TAG_LEN + n + TAG_LEN);

        let len_start = this.write_buf.len();
        this.write_buf.extend_from_slice(&(n as u16).to_be_bytes());
        let len_tag = this
            .write_aead
            .encrypt_in_place(
                &this.write_nonce,
                &mut this.write_buf[len_start..len_start + 2],
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        inc_nonce_le(&mut this.write_nonce);
        this.write_buf.extend_from_slice(&len_tag);

        let body_start = this.write_buf.len();
        this.write_buf.extend_from_slice(&buf[..n]);
        let body_tag = this
            .write_aead
            .encrypt_in_place(
                &this.write_nonce,
                &mut this.write_buf[body_start..body_start + n],
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
        inc_nonce_le(&mut this.write_nonce);
        this.write_buf.extend_from_slice(&body_tag);

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(w)) => this.write_buf.advance(w),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(w)) => this.write_buf.advance(w),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

struct SsUdpPacketConn {
    socket: Arc<UdpSocket>,
    cipher: SsCipher,
    master_key: Vec<u8>,
    session_id: u64,
    packet_id: AtomicU64,
}

#[async_trait]
impl PacketConn for SsUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let (n, plaintext) = loop {
            self.socket.readable().await?;
            let mut buf = UdpBufPool::global().checkout();
            let n = match self.socket.try_recv(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            };
            let data = &buf[..n];

            let pt = if self.cipher == SsCipher::Ss2022ChaCha20Poly1305 {
                if data.len() < 24 + TAG_LEN {
                    return Err(NebulaError::Protocol(
                        "truncated SS-2022 XChaCha UDP packet".into(),
                    ));
                }
                let xnonce = XNonce::from_slice(&data[..24]);
                let aead = XChaCha20Poly1305::new_from_slice(&self.master_key)
                    .map_err(|_| NebulaError::Protocol("invalid XChaCha key".into()))?;
                let pt = aead.decrypt(xnonce, &data[24..]).map_err(|_| {
                    NebulaError::Protocol("SS-2022 XChaCha UDP decrypt failed".into())
                })?;
                // Skip [session_id(8), packet_id(8), type(1), ts(8), client_sid(8), pad_len(2), pad]
                let hdr_off = 8 + 8 + 1 + 8 + 8;
                if pt.len() < hdr_off + 2 {
                    return Err(NebulaError::Protocol(
                        "truncated SS-2022 XChaCha body".into(),
                    ));
                }
                let pad_len = u16::from_be_bytes([pt[hdr_off], pt[hdr_off + 1]]) as usize;
                let body_off = hdr_off + 2 + pad_len;
                if body_off > pt.len() {
                    return Err(NebulaError::Protocol(
                        "SS-2022 XChaCha UDP padding exceeds packet length".into(),
                    ));
                }
                pt[body_off..].to_vec()
            } else if self.cipher.is_2022() {
                if data.len() < 16 + TAG_LEN {
                    return Err(NebulaError::Protocol(
                        "truncated SS-2022 AES UDP packet".into(),
                    ));
                }
                let sep_enc: [u8; 16] = data[..16].try_into().unwrap();
                let mut sep = sep_enc;
                match self.cipher {
                    SsCipher::Ss2022Aes128Gcm => {
                        Aes128::new(GenericArray::from_slice(&self.master_key))
                            .decrypt_block(GenericArray::from_mut_slice(&mut sep));
                    }
                    SsCipher::Ss2022Aes256Gcm => {
                        Aes256::new(GenericArray::from_slice(&self.master_key))
                            .decrypt_block(GenericArray::from_mut_slice(&mut sep));
                    }
                    _ => unreachable!(),
                }
                let subkey = derive_subkey(self.cipher, &self.master_key, &sep[..8])?;
                let aead = AeadBox::new(self.cipher, &subkey)?;
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sep[4..16]);
                let pt = aead.decrypt(&nonce, &data[16..])?;
                // Skip [type(1), ts(8), client_sid(8), pad_len(2), pad]
                let hdr_off = 1 + 8 + 8;
                if pt.len() < hdr_off + 2 {
                    return Err(NebulaError::Protocol("truncated SS-2022 AES body".into()));
                }
                let pad_len = u16::from_be_bytes([pt[hdr_off], pt[hdr_off + 1]]) as usize;
                let body_off = hdr_off + 2 + pad_len;
                if body_off > pt.len() {
                    return Err(NebulaError::Protocol(
                        "SS-2022 AES UDP padding exceeds packet length".into(),
                    ));
                }
                pt[body_off..].to_vec()
            } else {
                let salt_len = self.cipher.key_len();
                if data.len() < salt_len + TAG_LEN {
                    return Err(NebulaError::Protocol("truncated SS AEAD UDP packet".into()));
                }
                let subkey = derive_subkey(self.cipher, &self.master_key, &data[..salt_len])?;
                let aead = AeadBox::new(self.cipher, &subkey)?;
                aead.decrypt(&[0u8; 12], &data[salt_len..])?
            };
            break (n, pt);
        };
        let _ = n;

        let mut cursor = Cursor::new(&plaintext);
        let src = TargetAddr::decode_socks5(&mut cursor).await?;
        let pos = cursor.position() as usize;
        Ok(Packet {
            src: Some(src.clone()),
            dst: src,
            payload: Bytes::copy_from_slice(&plaintext[pos..]),
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let mut addr_buf = BytesMut::with_capacity(64);
        packet.dst.encode_socks5(&mut addr_buf)?;

        let wire = if self.cipher == SsCipher::Ss2022ChaCha20Poly1305 {
            let pkt_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
            let mut plain = Vec::with_capacity(27 + addr_buf.len() + packet.payload.len());
            plain.extend_from_slice(&self.session_id.to_be_bytes());
            plain.extend_from_slice(&pkt_id.to_be_bytes());
            plain.push(0x00); // client packet type
            plain.extend_from_slice(&unix_ts_secs().to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes()); // pad_len
            plain.extend_from_slice(&addr_buf);
            plain.extend_from_slice(&packet.payload);

            let mut nonce_bytes = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut nonce_bytes);
            let aead = XChaCha20Poly1305::new_from_slice(&self.master_key)
                .map_err(|_| NebulaError::Protocol("invalid XChaCha key".into()))?;
            let ct = aead
                .encrypt(XNonce::from_slice(&nonce_bytes), plain.as_slice())
                .map_err(|_| NebulaError::Protocol("SS-2022 XChaCha UDP encrypt failed".into()))?;
            let mut out = Vec::with_capacity(24 + ct.len());
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct);
            out
        } else if self.cipher.is_2022() {
            let pkt_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
            let mut sep = [0u8; 16];
            sep[0..8].copy_from_slice(&self.session_id.to_be_bytes());
            sep[8..16].copy_from_slice(&pkt_id.to_be_bytes());
            let sep_enc = aes_ecb_encrypt_block(self.cipher, &self.master_key, &sep)?;
            let subkey = derive_subkey(self.cipher, &self.master_key, &sep[..8])?;
            let aead = AeadBox::new(self.cipher, &subkey)?;
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sep[4..16]);

            let mut plain = Vec::with_capacity(11 + addr_buf.len() + packet.payload.len());
            plain.push(0x00); // client packet type
            plain.extend_from_slice(&unix_ts_secs().to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes()); // pad_len
            plain.extend_from_slice(&addr_buf);
            plain.extend_from_slice(&packet.payload);

            let ct = aead.encrypt(&nonce, &plain)?;
            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&sep_enc);
            out.extend_from_slice(&ct);
            out
        } else {
            let mut salt = vec![0u8; self.cipher.key_len()];
            rand::thread_rng().fill_bytes(&mut salt);
            let subkey = derive_subkey(self.cipher, &self.master_key, &salt)?;
            let aead = AeadBox::new(self.cipher, &subkey)?;
            let mut plain = Vec::with_capacity(addr_buf.len() + packet.payload.len());
            plain.extend_from_slice(&addr_buf);
            plain.extend_from_slice(&packet.payload);
            let ct = aead.encrypt(&[0u8; 12], &plain)?;
            let mut out = Vec::with_capacity(salt.len() + ct.len());
            out.extend_from_slice(&salt);
            out.extend_from_slice(&ct);
            out
        };

        self.socket.send(&wire).await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.local_addr().ok()
    }

    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

async fn resolve_socket_addr(target: &TargetAddr) -> Result<SocketAddr> {
    if let Some(ip) = target.as_ip() {
        return Ok(SocketAddr::new(ip, target.port));
    }
    let dom = target
        .as_domain()
        .ok_or_else(|| NebulaError::Protocol("missing Shadowsocks server host".into()))?;
    tokio::net::lookup_host((dom, target.port))
        .await?
        .next()
        .ok_or_else(|| NebulaError::Dns(format!("no IP for Shadowsocks server {dom}")))
}

/// Wraps a real async stream as a Shadowsocks AES-256-GCM endpoint for loopback benchmarking.
#[doc(hidden)]
pub fn bench_ss_aes256_wrap(stream: ProxyStream, is_server: bool) -> ProxyStream {
    let cipher = SsCipher::Aes256Gcm;
    let master_key = vec![0x42u8; 32];
    let c2s_salt = [0x01u8; 32];
    let s2c_salt = [0x02u8; 32];
    let (write_salt, read_salt) = if is_server {
        (&s2c_salt, &c2s_salt)
    } else {
        (&c2s_salt, &s2c_salt)
    };
    let write_key = derive_subkey(cipher, &master_key, write_salt).unwrap();
    let read_key = derive_subkey(cipher, &master_key, read_salt).unwrap();
    Box::new(SsTcpStream {
        inner: stream,
        cipher,
        master_key,
        req_salt: None,
        write_aead: AeadBox::new(cipher, &write_key).unwrap(),
        write_nonce: [0u8; 12],
        read_aead: Some(AeadBox::new(cipher, &read_key).unwrap()),
        read_nonce: [0u8; 12],
        raw_in: BytesMut::new(),
        plain_in: BytesMut::new(),
        write_buf: BytesMut::new(),
        pending_chunk_len: None,
        ss2022_resp_header_done: true,
    })
}

/// Constructs a paired `(client, server)` AES-256-GCM Shadowsocks duplex stream for benchmarking.
#[doc(hidden)]
pub fn bench_ss_aes256_pair(capacity: usize) -> (ProxyStream, ProxyStream) {
    let cipher = SsCipher::Aes256Gcm;
    let master_key = vec![0x42u8; 32];
    let c2s_salt = [0x01u8; 32];
    let s2c_salt = [0x02u8; 32];
    let c2s_key = derive_subkey(cipher, &master_key, &c2s_salt).unwrap();
    let s2c_key = derive_subkey(cipher, &master_key, &s2c_salt).unwrap();
    let (a, b) = tokio::io::duplex(capacity);
    let client = SsTcpStream {
        inner: Box::new(a),
        cipher,
        master_key: master_key.clone(),
        req_salt: None,
        write_aead: AeadBox::new(cipher, &c2s_key).unwrap(),
        write_nonce: [0u8; 12],
        read_aead: Some(AeadBox::new(cipher, &s2c_key).unwrap()),
        read_nonce: [0u8; 12],
        raw_in: BytesMut::new(),
        plain_in: BytesMut::new(),
        write_buf: BytesMut::new(),
        pending_chunk_len: None,
        ss2022_resp_header_done: true,
    };
    let server = SsTcpStream {
        inner: Box::new(b),
        cipher,
        master_key,
        req_salt: None,
        write_aead: AeadBox::new(cipher, &s2c_key).unwrap(),
        write_nonce: [0u8; 12],
        read_aead: Some(AeadBox::new(cipher, &c2s_key).unwrap()),
        read_nonce: [0u8; 12],
        raw_in: BytesMut::new(),
        plain_in: BytesMut::new(),
        write_buf: BytesMut::new(),
        pending_chunk_len: None,
        ss2022_resp_header_done: true,
    };
    (Box::new(client), Box::new(server))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use nebula_core::Network;
    use nebula_transport::DirectDialer;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    async fn run_mock_ss_tcp_server(listener: TcpListener, cipher: SsCipher, master_key: Vec<u8>) {
        let (mut s, _) = listener.accept().await.unwrap();
        let key_len = cipher.key_len();
        let mut req_salt = vec![0u8; key_len];
        s.read_exact(&mut req_salt).await.unwrap();
        let read_subkey = derive_subkey(cipher, &master_key, &req_salt).unwrap();
        let read_aead = AeadBox::new(cipher, &read_subkey).unwrap();
        let mut read_nonce = [0u8; 12];

        // Read header
        if cipher.is_2022() {
            let mut ct_fixed = vec![0u8; 11 + TAG_LEN];
            s.read_exact(&mut ct_fixed).await.unwrap();
            let fixed = read_aead.decrypt(&read_nonce, &ct_fixed).unwrap();
            inc_nonce_le(&mut read_nonce);
            let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
            let mut ct_var = vec![0u8; var_len + TAG_LEN];
            s.read_exact(&mut ct_var).await.unwrap();
            let var = read_aead.decrypt(&read_nonce, &ct_var).unwrap();
            inc_nonce_le(&mut read_nonce);
            let mut cur = Cursor::new(&var);
            let _dst = TargetAddr::decode_socks5(&mut cur).await.unwrap();
        } else {
            let mut ct_len = vec![0u8; 2 + TAG_LEN];
            s.read_exact(&mut ct_len).await.unwrap();
            let lb = read_aead.decrypt(&read_nonce, &ct_len).unwrap();
            inc_nonce_le(&mut read_nonce);
            let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
            let mut ct_addr = vec![0u8; len + TAG_LEN];
            s.read_exact(&mut ct_addr).await.unwrap();
            let addr_bytes = read_aead.decrypt(&read_nonce, &ct_addr).unwrap();
            inc_nonce_le(&mut read_nonce);
            let mut cur = Cursor::new(&addr_bytes);
            let _dst = TargetAddr::decode_socks5(&mut cur).await.unwrap();
        }

        // Send response salt (+ SS-2022 response header)
        let mut resp_salt = vec![0u8; key_len];
        rand::thread_rng().fill_bytes(&mut resp_salt);
        let write_subkey = derive_subkey(cipher, &master_key, &resp_salt).unwrap();
        let write_aead = AeadBox::new(cipher, &write_subkey).unwrap();
        let mut write_nonce = [0u8; 12];
        s.write_all(&resp_salt).await.unwrap();
        if cipher.is_2022() {
            let mut hdr = Vec::with_capacity(11 + key_len);
            hdr.push(0x01);
            hdr.extend_from_slice(&unix_ts_secs().to_be_bytes());
            hdr.extend_from_slice(&req_salt);
            hdr.extend_from_slice(&0u16.to_be_bytes());
            let ct = write_aead.encrypt(&write_nonce, &hdr).unwrap();
            inc_nonce_le(&mut write_nonce);
            s.write_all(&ct).await.unwrap();
        }

        // Echo chunks
        let mut ct_len = vec![0u8; 2 + TAG_LEN];
        while s.read_exact(&mut ct_len).await.is_ok() {
            let lb = read_aead.decrypt(&read_nonce, &ct_len).unwrap();
            inc_nonce_le(&mut read_nonce);
            let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
            let mut ct_body = vec![0u8; len + TAG_LEN];
            s.read_exact(&mut ct_body).await.unwrap();
            let body = read_aead.decrypt(&read_nonce, &ct_body).unwrap();
            inc_nonce_le(&mut read_nonce);

            let out_len = write_aead
                .encrypt(&write_nonce, &(body.len() as u16).to_be_bytes())
                .unwrap();
            inc_nonce_le(&mut write_nonce);
            let out_body = write_aead.encrypt(&write_nonce, &body).unwrap();
            inc_nonce_le(&mut write_nonce);
            s.write_all(&out_len).await.unwrap();
            s.write_all(&out_body).await.unwrap();
            s.flush().await.unwrap();
        }
    }

    async fn run_mock_ss_udp_server(sock: UdpSocket, cipher: SsCipher, master_key: Vec<u8>) {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let data = &buf[..n];

            let reply = if cipher == SsCipher::Ss2022ChaCha20Poly1305 {
                let aead = XChaCha20Poly1305::new_from_slice(&master_key).unwrap();
                let pt = aead
                    .decrypt(XNonce::from_slice(&data[..24]), &data[24..])
                    .unwrap();
                let client_sid = &pt[..8];
                let pad_len = u16::from_be_bytes([pt[25], pt[26]]) as usize;
                let addr_and_payload = &pt[27 + pad_len..];

                let mut resp_plain = Vec::new();
                resp_plain.extend_from_slice(&rand::random::<u64>().to_be_bytes());
                resp_plain.extend_from_slice(&0u64.to_be_bytes());
                resp_plain.push(0x01);
                resp_plain.extend_from_slice(&unix_ts_secs().to_be_bytes());
                resp_plain.extend_from_slice(client_sid);
                resp_plain.extend_from_slice(&0u16.to_be_bytes());
                resp_plain.extend_from_slice(addr_and_payload);
                let mut n2 = [0u8; 24];
                rand::thread_rng().fill_bytes(&mut n2);
                let ct = aead
                    .encrypt(XNonce::from_slice(&n2), resp_plain.as_slice())
                    .unwrap();
                let mut out = n2.to_vec();
                out.extend_from_slice(&ct);
                out
            } else if cipher.is_2022() {
                let sep_enc: [u8; 16] = data[..16].try_into().unwrap();
                let sep = aes_ecb_decrypt_block(cipher, &master_key, &sep_enc).unwrap();
                let client_sid = &sep[..8];
                let subkey = derive_subkey(cipher, &master_key, client_sid).unwrap();
                let aead = AeadBox::new(cipher, &subkey).unwrap();
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sep[4..16]);
                let pt = aead.decrypt(&nonce, &data[16..]).unwrap();
                let pad_len = u16::from_be_bytes([pt[9], pt[10]]) as usize;
                let addr_and_payload = &pt[11 + pad_len..];

                let mut rsep = [0u8; 16];
                rsep[..8].copy_from_slice(&rand::random::<u64>().to_be_bytes());
                let rsep_enc = aes_ecb_encrypt_block(cipher, &master_key, &rsep).unwrap();
                let rsub = derive_subkey(cipher, &master_key, &rsep[..8]).unwrap();
                let raead = AeadBox::new(cipher, &rsub).unwrap();
                let mut rnonce = [0u8; 12];
                rnonce.copy_from_slice(&rsep[4..16]);
                let mut rplain = Vec::new();
                rplain.push(0x01);
                rplain.extend_from_slice(&unix_ts_secs().to_be_bytes());
                rplain.extend_from_slice(client_sid);
                rplain.extend_from_slice(&0u16.to_be_bytes());
                rplain.extend_from_slice(addr_and_payload);
                let ct = raead.encrypt(&rnonce, &rplain).unwrap();
                let mut out = rsep_enc.to_vec();
                out.extend_from_slice(&ct);
                out
            } else {
                let sl = cipher.key_len();
                let sub = derive_subkey(cipher, &master_key, &data[..sl]).unwrap();
                let pt = AeadBox::new(cipher, &sub)
                    .unwrap()
                    .decrypt(&[0u8; 12], &data[sl..])
                    .unwrap();
                let mut rsalt = vec![0u8; sl];
                rand::thread_rng().fill_bytes(&mut rsalt);
                let rsub = derive_subkey(cipher, &master_key, &rsalt).unwrap();
                let ct = AeadBox::new(cipher, &rsub)
                    .unwrap()
                    .encrypt(&[0u8; 12], &pt)
                    .unwrap();
                let mut out = rsalt;
                out.extend_from_slice(&ct);
                out
            };

            let _ = sock.send_to(&reply, peer).await;
        }
    }

    #[tokio::test]
    async fn shadowsocks_all_6_ciphers_tcp_40kb_and_udp() {
        let cases = [
            ("aes-128-gcm", "my-pass".to_string()),
            ("aes-256-gcm", "my-pass-256".to_string()),
            ("chacha20-ietf-poly1305", "my-pass-cc".to_string()),
            (
                "2022-blake3-aes-128-gcm",
                base64::engine::general_purpose::STANDARD.encode([11u8; 16]),
            ),
            (
                "2022-blake3-aes-256-gcm",
                base64::engine::general_purpose::STANDARD.encode([22u8; 32]),
            ),
            (
                "2022-blake3-chacha20-poly1305",
                base64::engine::general_purpose::STANDARD.encode([33u8; 32]),
            ),
        ];

        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 253) as u8).collect();
        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));

        for (method, password) in cases {
            let cipher = SsCipher::parse(method).unwrap();
            let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();
            let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp_addr = udp_sock.local_addr().unwrap();

            let ob = ShadowsocksOutbound::new(
                "ss",
                TargetAddr::from_socket_addr(tcp_addr),
                method,
                &password,
                true,
                dialer.clone(),
            )
            .unwrap();
            let mk = ob.master_key.clone();

            let srv_tcp = tokio::spawn(run_mock_ss_tcp_server(tcp_listener, cipher, mk.clone()));
            let dst = TargetAddr::from_domain("example.com", 443);
            let meta = SessionMetadata::new(
                "t",
                "t",
                Network::Tcp,
                "127.0.0.1:50000".parse().unwrap(),
                dst.clone(),
            );
            let mut stream = ob.dial_tcp(&dst, &meta).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload, "TCP 40KB mismatch for {method}");
            drop(stream);
            srv_tcp.await.unwrap();

            // UDP test
            let ob_udp = ShadowsocksOutbound::new(
                "ss-u",
                TargetAddr::from_socket_addr(udp_addr),
                method,
                &password,
                true,
                dialer.clone(),
            )
            .unwrap();
            let srv_udp = tokio::spawn(run_mock_ss_udp_server(udp_sock, cipher, mk));
            let pc = ob_udp.dial_udp(&dst, &meta).await.unwrap();
            let mut resp = None;
            for _ in 0..3 {
                pc.send_packet(Packet {
                    src: None,
                    dst: dst.clone(),
                    payload: Bytes::from_static(b"ss-udp-ping"),
                })
                .await
                .unwrap();
                if let Ok(Ok(pkt)) =
                    tokio::time::timeout(Duration::from_millis(500), pc.recv_packet()).await
                {
                    resp = Some(pkt);
                    break;
                }
            }
            let resp = resp.unwrap_or_else(|| panic!("UDP timeout for {method}"));
            assert_eq!(
                &resp.payload[..],
                b"ss-udp-ping",
                "UDP mismatch for {method}"
            );
            srv_udp.abort();
        }
    }

    #[tokio::test]
    async fn shadowsocks_nested_read_does_not_panic() {
        let cipher = SsCipher::Aes256Gcm;
        let master_key = vec![0x11u8; 32];
        let subkey = derive_subkey(cipher, &master_key, &[0x22u8; 32]).unwrap();
        let make_stream = move |inner: ProxyStream| SsTcpStream {
            inner,
            cipher,
            master_key: master_key.clone(),
            req_salt: None,
            write_aead: AeadBox::new(cipher, &subkey).unwrap(),
            write_nonce: [0u8; 12],
            read_aead: Some(AeadBox::new(cipher, &subkey).unwrap()),
            read_nonce: [0u8; 12],
            raw_in: BytesMut::new(),
            plain_in: BytesMut::new(),
            write_buf: BytesMut::new(),
            pending_chunk_len: None,
            ss2022_resp_header_done: true,
        };

        // 1. Nested pending poll must not panic with RefCell already borrowed.
        let (a, _b) = tokio::io::duplex(4096);
        let inner = make_stream(Box::new(a));
        let mut outer = make_stream(Box::new(inner));
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_millis(30), outer.read(&mut buf)).await;
        assert!(res.is_err(), "expected pending read timeout, got {res:?}");

        // 2. Full nested encrypted roundtrip (outer -> inner -> inner_srv -> outer_srv).
        let (srv_end, cli_end) = tokio::io::duplex(64 * 1024);
        let inner_cli = make_stream(Box::new(cli_end));
        let mut outer_cli = make_stream(Box::new(inner_cli));
        let payload: Vec<u8> = (0..20_000usize).map(|i| (i % 251) as u8).collect();
        let payload_srv = payload.clone();
        let writer = tokio::spawn(async move {
            let inner_srv = make_stream(Box::new(srv_end));
            let mut outer_srv = make_stream(Box::new(inner_srv));
            outer_srv.write_all(&payload_srv).await.unwrap();
            outer_srv.flush().await.unwrap();
            outer_srv.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        outer_cli.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got, payload);
    }
}
