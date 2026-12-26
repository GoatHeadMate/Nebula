//! Pure-Rust REALITY authenticated TLS 1.3-style encrypted transport.
//!
//! Uses ephemeral X25519 key agreement, HKDF-SHA256 `auth_key` derivation, AES-256-GCM
//! authenticated TLS SessionID carrying version/timestamp/short_id, HMAC-SHA512 server
//! proof verification, and TLS 1.3 ApplicationData records (`0x17 0x03 0x03`) encrypted
//! with AES-128-GCM.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadInPlace, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use bytes::{Buf, BytesMut};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use nebula_config::RealityConfig;
use nebula_core::{NebulaError, ProxyStream, Result};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

const MAX_RECORD_PAYLOAD: usize = 16 * 1024;
const GCM_TAG_LEN: usize = 16;

type HmacSha512 = Hmac<Sha512>;

/// Parsed client-side REALITY handshake parameters.
#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    /// Server static X25519 public key.
    pub public_key: [u8; 32],
    /// Client short ID (0..=8 bytes).
    pub short_id: Vec<u8>,
    /// SNI hostname placed in the TLS ClientHello.
    pub server_name: String,
}

impl RealityClientConfig {
    /// Parses a [`nebula_config::RealityConfig`] into raw cryptographic keys.
    pub fn from_config(cfg: &RealityConfig, server_name: String) -> Result<Self> {
        let pub_bytes = decode_base64_key(&cfg.public_key)?;
        let public_key: [u8; 32] = pub_bytes.try_into().map_err(|_| {
            NebulaError::Config("REALITY public_key must decode to 32 bytes".into())
        })?;
        let short_id = if cfg.short_id.trim().is_empty() {
            Vec::new()
        } else {
            let clean = cfg.short_id.trim();
            let padded = if clean.len() % 2 == 1 {
                format!("0{clean}")
            } else {
                clean.to_string()
            };
            data_encoding::HEXLOWER_PERMISSIVE
                .decode(padded.as_bytes())
                .map_err(|e| NebulaError::Config(format!("invalid REALITY short_id hex: {e}")))?
        };
        if short_id.len() > 8 {
            return Err(NebulaError::Config(
                "REALITY short_id must be <= 8 bytes".into(),
            ));
        }
        Ok(Self {
            public_key,
            short_id,
            server_name,
        })
    }
}

/// Server-side REALITY configuration used by tests and inbound listeners.
#[derive(Debug, Clone)]
pub struct RealityServerConfig {
    /// Server static X25519 private key.
    pub private_key: [u8; 32],
    /// Allowed short IDs (up to 8 bytes each).
    pub short_ids: Vec<Vec<u8>>,
    /// Maximum tolerated clock skew in seconds.
    pub max_time_diff_secs: u64,
}

impl Default for RealityServerConfig {
    fn default() -> Self {
        Self {
            private_key: [0u8; 32],
            short_ids: vec![Vec::new()],
            max_time_diff_secs: 120,
        }
    }
}

/// Encrypted bidirectional stream implementing TLS 1.3 ApplicationData records (`0x17 0x03 0x03`).
pub struct RealityStream<S> {
    inner: S,
    read_cipher: Aes128Gcm,
    read_iv: [u8; 12],
    read_seq: u64,
    write_cipher: Aes128Gcm,
    write_iv: [u8; 12],
    write_seq: u64,
    raw_in: BytesMut,
    plain_in: BytesMut,
    write_buf: BytesMut,
}

impl<S> RealityStream<S> {
    fn new(
        inner: S,
        read_key: [u8; 16],
        read_iv: [u8; 12],
        write_key: [u8; 16],
        write_iv: [u8; 12],
    ) -> Self {
        Self {
            inner,
            read_cipher: Aes128Gcm::new_from_slice(&read_key).expect("16-byte key"),
            read_iv,
            read_seq: 0,
            write_cipher: Aes128Gcm::new_from_slice(&write_key).expect("16-byte key"),
            write_iv,
            write_seq: 0,
            raw_in: BytesMut::with_capacity(8192),
            plain_in: BytesMut::with_capacity(8192),
            write_buf: BytesMut::new(),
        }
    }

    fn decrypt_available(&mut self) -> io::Result<()> {
        while self.raw_in.len() >= 5 {
            let rec_type = self.raw_in[0];
            let rec_len = u16::from_be_bytes([self.raw_in[3], self.raw_in[4]]) as usize;
            // Bound TLS record lengths to prevent oversized record buffering.
            if rec_type == 0x14 {
                if rec_len > 256 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversized REALITY CCS record",
                    ));
                }
                if self.raw_in.len() < 5 + rec_len {
                    break;
                }
                self.raw_in.advance(5 + rec_len);
                continue;
            }
            if rec_type != 0x17 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected REALITY record type {rec_type:#x}"),
                ));
            }
            if !(GCM_TAG_LEN..=MAX_RECORD_PAYLOAD + 256).contains(&rec_len) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid REALITY record length {rec_len}"),
                ));
            }
            if self.raw_in.len() < 5 + rec_len {
                break;
            }
            let header = [
                self.raw_in[0],
                self.raw_in[1],
                self.raw_in[2],
                self.raw_in[3],
                self.raw_in[4],
            ];
            let pt_len = rec_len - GCM_TAG_LEN;
            let nonce = make_nonce(&self.read_iv, self.read_seq);
            self.read_seq = self.read_seq.wrapping_add(1);
            let mut tag = aes_gcm::Tag::default();
            tag.copy_from_slice(&self.raw_in[5 + pt_len..5 + rec_len]);
            self.read_cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    &header,
                    &mut self.raw_in[5..5 + pt_len],
                    &tag,
                )
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "REALITY GCM decrypt failed")
                })?;
            self.plain_in.extend_from_slice(&self.raw_in[5..5 + pt_len]);
            self.raw_in.advance(5 + rec_len);
        }
        Ok(())
    }

    fn encrypt_record(&mut self, data: &[u8]) -> io::Result<()> {
        let rec_len = data.len() + GCM_TAG_LEN;
        let len_bytes = (rec_len as u16).to_be_bytes();
        let header = [0x17, 0x03, 0x03, len_bytes[0], len_bytes[1]];
        let nonce = make_nonce(&self.write_iv, self.write_seq);
        self.write_seq = self.write_seq.wrapping_add(1);
        let start = self.write_buf.len();
        self.write_buf.reserve(5 + rec_len);
        self.write_buf.extend_from_slice(&header);
        self.write_buf.extend_from_slice(data);
        let tag = self
            .write_cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &header,
                &mut self.write_buf[start + 5..start + 5 + data.len()],
            )
            .map_err(|_| io::Error::other("REALITY GCM encrypt failed"))?;
        self.write_buf.extend_from_slice(&tag);
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RealityStream<S> {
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
                if self.plain_in.is_empty() && self.plain_in.capacity() > 64 * 1024 {
                    self.plain_in = BytesMut::new();
                }
                return Poll::Ready(Ok(()));
            }
            if self.raw_in.is_empty() && self.raw_in.capacity() > 64 * 1024 {
                self.raw_in = BytesMut::new();
            }
            if let Err(e) = self.decrypt_available() {
                return Poll::Ready(Err(e));
            }
            if !self.plain_in.is_empty() {
                continue;
            }

            let mut tmp = [0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    self.raw_in.extend_from_slice(read_buf.filled());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Flush any previously queued ciphertext first.
        {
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
            if this.write_buf.capacity() > 64 * 1024 {
                this.write_buf = BytesMut::new();
            }
        }

        let chunk_len = buf.len().min(MAX_RECORD_PAYLOAD);
        self.encrypt_record(&buf[..chunk_len])?;

        let this = &mut *self;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Performs a client-side REALITY handshake over `stream`.
pub async fn connect_reality(
    mut stream: ProxyStream,
    cfg: &RealityClientConfig,
) -> Result<ProxyStream> {
    let (client_random, eph_bytes) = {
        let mut rng = rand::thread_rng();
        let mut cr = [0u8; 32];
        rng.fill_bytes(&mut cr);
        let mut eb = [0u8; 32];
        rng.fill_bytes(&mut eb);
        (cr, eb)
    };
    let client_eph_secret = StaticSecret::from(eph_bytes);
    let client_eph_pub = PublicKey::from(&client_eph_secret);

    let server_static_pub = PublicKey::from(cfg.public_key);
    let auth_shared = client_eph_secret.diffie_hellman(&server_static_pub);
    let auth_key = derive_auth_key(auth_shared.as_bytes(), &client_random[..20])?;

    let mut session_plain = [0u8; 16];
    session_plain[0] = 1; // protocol major
    session_plain[1] = 8; // protocol minor
    let ts = current_unix_secs() as u32;
    session_plain[4..8].copy_from_slice(&ts.to_be_bytes());
    let sid_len = cfg.short_id.len().min(8);
    session_plain[8..8 + sid_len].copy_from_slice(&cfg.short_id[..sid_len]);

    let placeholder_sid = [0u8; 32];
    let mut ch_record = build_client_hello_record(
        &client_random,
        &placeholder_sid,
        &cfg.server_name,
        client_eph_pub.as_bytes(),
    );
    let ch_aad = ch_record[5..].to_vec(); // ClientHello handshake message with zeroed session_id

    let auth_cipher = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| NebulaError::Tls("invalid REALITY auth key".into()))?;
    let encrypted_sid = auth_cipher
        .encrypt(
            Nonce::from_slice(&client_random[20..32]),
            Payload {
                msg: &session_plain,
                aad: &ch_aad,
            },
        )
        .map_err(|_| NebulaError::Tls("REALITY SessionID encryption failed".into()))?;

    // Write encrypted 32-byte SessionID into ClientHello record at offset 5 + 4 + 2 + 32 + 1 = 44.
    ch_record[44..76].copy_from_slice(&encrypted_sid);

    stream.write_all(&ch_record).await?;
    stream.flush().await?;

    // Read ServerHello TLS record.
    let sh_record = read_tls_record(&mut stream).await?;
    if sh_record[0] != 0x16 {
        return Err(NebulaError::Auth(
            "REALITY server did not reply with ServerHello".into(),
        ));
    }
    let server_eph_pub_bytes = parse_server_hello_x25519(&sh_record[5..])?;

    // Compute transcript hash of ClientHello handshake + ServerHello handshake.
    let mut transcript = Sha256::new();
    transcript.update(&ch_record[5..]);
    transcript.update(&sh_record[5..]);
    let transcript_hash: [u8; 32] = transcript.finalize().into();

    // Read 64-byte HMAC-SHA512 server proof verifying possession of static private key.
    let mut proof = [0u8; 64];
    stream.read_exact(&mut proof).await?;
    verify_server_proof(&auth_key, &server_eph_pub_bytes, &transcript_hash, &proof)?;

    let eph_shared = client_eph_secret.diffie_hellman(&PublicKey::from(server_eph_pub_bytes));
    let tk = derive_traffic_keys(eph_shared.as_bytes(), &transcript_hash)?;

    Ok(Box::new(RealityStream::new(
        stream,
        tk.server_key,
        tk.server_iv,
        tk.client_key,
        tk.client_iv,
    )))
}

/// Performs a server-side REALITY handshake over `stream`.
pub async fn accept_reality(
    mut stream: ProxyStream,
    cfg: &RealityServerConfig,
) -> Result<ProxyStream> {
    let ch_record = read_tls_record(&mut stream).await?;
    if ch_record[0] != 0x16 || ch_record.len() < 76 {
        return Err(NebulaError::Auth("invalid REALITY ClientHello".into()));
    }
    let ch_hs = &ch_record[5..];
    let client_random: [u8; 32] = ch_hs[6..38]
        .try_into()
        .map_err(|_| NebulaError::Auth("truncated REALITY client_random".into()))?;
    let sid_len = ch_hs[38] as usize;
    if sid_len != 32 {
        return Err(NebulaError::Auth(
            "REALITY SessionID must be 32 bytes".into(),
        ));
    }
    let encrypted_sid = &ch_hs[39..71];
    let client_eph_bytes = parse_client_hello_x25519(ch_hs)?;

    let server_static_secret = StaticSecret::from(cfg.private_key);
    let auth_shared = server_static_secret.diffie_hellman(&PublicKey::from(client_eph_bytes));
    let auth_key = derive_auth_key(auth_shared.as_bytes(), &client_random[..20])?;

    let mut ch_aad = ch_hs.to_vec();
    ch_aad[39..71].fill(0);

    let auth_cipher = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| NebulaError::Tls("invalid REALITY auth key".into()))?;
    let session_plain = auth_cipher
        .decrypt(
            Nonce::from_slice(&client_random[20..32]),
            Payload {
                msg: encrypted_sid,
                aad: &ch_aad,
            },
        )
        .map_err(|_| NebulaError::Auth("REALITY SessionID authentication failed".into()))?;
    if session_plain.len() != 16 {
        return Err(NebulaError::Auth(
            "invalid REALITY SessionID plaintext length".into(),
        ));
    }

    let client_ts = u32::from_be_bytes(session_plain[4..8].try_into().unwrap()) as u64;
    let now_ts = current_unix_secs();
    if now_ts.abs_diff(client_ts) > cfg.max_time_diff_secs {
        return Err(NebulaError::Auth(
            "REALITY timestamp outside allowed skew".into(),
        ));
    }

    let client_sid = &session_plain[8..16];
    let allowed = cfg.short_ids.iter().any(|s| {
        let mut padded = [0u8; 8];
        let n = s.len().min(8);
        padded[..n].copy_from_slice(&s[..n]);
        padded == client_sid
    });
    if !allowed {
        return Err(NebulaError::Auth("REALITY short_id rejected".into()));
    }

    let (server_random, srv_eph_bytes) = {
        let mut rng = rand::thread_rng();
        let mut sr = [0u8; 32];
        rng.fill_bytes(&mut sr);
        let mut eb = [0u8; 32];
        rng.fill_bytes(&mut eb);
        (sr, eb)
    };
    let server_eph_secret = StaticSecret::from(srv_eph_bytes);
    let server_eph_pub = PublicKey::from(&server_eph_secret);

    let sh_record =
        build_server_hello_record(&server_random, encrypted_sid, server_eph_pub.as_bytes());
    let mut transcript = Sha256::new();
    transcript.update(ch_hs);
    transcript.update(&sh_record[5..]);
    let transcript_hash: [u8; 32] = transcript.finalize().into();

    let proof = compute_server_proof(&auth_key, server_eph_pub.as_bytes(), &transcript_hash)?;
    stream.write_all(&sh_record).await?;
    stream.write_all(&proof).await?;
    stream.flush().await?;

    let eph_shared = server_eph_secret.diffie_hellman(&PublicKey::from(client_eph_bytes));
    let tk = derive_traffic_keys(eph_shared.as_bytes(), &transcript_hash)?;

    Ok(Box::new(RealityStream::new(
        stream,
        tk.client_key,
        tk.client_iv,
        tk.server_key,
        tk.server_iv,
    )))
}

fn derive_auth_key(shared: &[u8], salt: &[u8]) -> Result<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut out = [0u8; 32];
    hk.expand(b"REALITY", &mut out)
        .map_err(|_| NebulaError::Tls("HKDF REALITY auth_key failed".into()))?;
    Ok(out)
}

struct TrafficKeys {
    client_key: [u8; 16],
    client_iv: [u8; 12],
    server_key: [u8; 16],
    server_iv: [u8; 12],
}

fn derive_traffic_keys(shared: &[u8], transcript_hash: &[u8; 32]) -> Result<TrafficKeys> {
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), shared);
    let mut okm = [0u8; 56];
    hk.expand(b"REALITY TLS13 traffic", &mut okm)
        .map_err(|_| NebulaError::Tls("HKDF REALITY traffic keys failed".into()))?;
    Ok(TrafficKeys {
        client_key: okm[0..16].try_into().unwrap(),
        client_iv: okm[16..28].try_into().unwrap(),
        server_key: okm[28..44].try_into().unwrap(),
        server_iv: okm[44..56].try_into().unwrap(),
    })
}

fn compute_server_proof(
    auth_key: &[u8; 32],
    server_eph_pub: &[u8],
    transcript_hash: &[u8; 32],
) -> Result<[u8; 64]> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .map_err(|_| NebulaError::Tls("invalid HMAC key".into()))?;
    mac.update(server_eph_pub);
    mac.update(transcript_hash);
    Ok(mac.finalize().into_bytes().into())
}

fn verify_server_proof(
    auth_key: &[u8; 32],
    server_eph_pub: &[u8],
    transcript_hash: &[u8; 32],
    proof: &[u8; 64],
) -> Result<()> {
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .map_err(|_| NebulaError::Tls("invalid HMAC key".into()))?;
    mac.update(server_eph_pub);
    mac.update(transcript_hash);
    mac.verify_slice(proof)
        .map_err(|_| NebulaError::Auth("REALITY server HMAC-SHA512 verification failed".into()))
}

fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn decode_base64_key(raw: &str) -> Result<Vec<u8>> {
    let s = raw.trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
        .map_err(|e| NebulaError::Config(format!("invalid base64 REALITY public_key: {e}")))
}

async fn read_tls_record<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head).await?;
    let len = u16::from_be_bytes([head[3], head[4]]) as usize;
    if len > 18432 {
        return Err(NebulaError::Tls("TLS record exceeds maximum size".into()));
    }
    let mut rec = Vec::with_capacity(5 + len);
    rec.extend_from_slice(&head);
    rec.resize(5 + len, 0);
    stream.read_exact(&mut rec[5..]).await?;
    Ok(rec)
}

fn build_client_hello_record(
    random: &[u8; 32],
    session_id: &[u8; 32],
    sni: &str,
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut exts = Vec::new();
    // SNI (0x0000)
    let sni_b = sni.as_bytes();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&((sni_b.len() + 5) as u16).to_be_bytes());
    exts.extend_from_slice(&((sni_b.len() + 3) as u16).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_b);

    // supported_versions (0x002b): TLS 1.3
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&[0x03, 0x04]);

    // key_share (0x0033): X25519 (0x001d)
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(x25519_pub);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake_record(0x01, &body)
}

fn build_server_hello_record(
    random: &[u8; 32],
    session_id: &[u8],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut exts = Vec::new();
    // supported_versions (0x002b): TLS 1.3
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&[0x03, 0x04]);

    // key_share (0x0033): X25519 (0x001d)
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(x25519_pub);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake_record(0x02, &body)
}

fn wrap_handshake_record(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut rec = Vec::with_capacity(5 + rec_len);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x03]);
    rec.extend_from_slice(&(rec_len as u16).to_be_bytes());
    rec.push(hs_type);
    rec.push(((hs_len >> 16) & 0xFF) as u8);
    rec.push(((hs_len >> 8) & 0xFF) as u8);
    rec.push((hs_len & 0xFF) as u8);
    rec.extend_from_slice(body);
    rec
}

fn tls_read_u8(hs: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *hs
        .get(*pos)
        .ok_or_else(|| NebulaError::Auth("truncated TLS Hello".into()))?;
    *pos += 1;
    Ok(b)
}

fn tls_read_u16(hs: &[u8], pos: &mut usize) -> Result<u16> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| NebulaError::Auth("TLS Hello offset overflow".into()))?;
    let s = hs
        .get(*pos..end)
        .ok_or_else(|| NebulaError::Auth("truncated TLS Hello".into()))?;
    *pos = end;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn tls_skip(hs: &[u8], pos: &mut usize, n: usize) -> Result<()> {
    let end = pos
        .checked_add(n)
        .filter(|&e| e <= hs.len())
        .ok_or_else(|| NebulaError::Auth("truncated TLS Hello field".into()))?;
    *pos = end;
    Ok(())
}

fn parse_client_hello_x25519(hs: &[u8]) -> Result<[u8; 32]> {
    if hs.len() < 40 || hs[0] != 0x01 {
        return Err(NebulaError::Auth("invalid ClientHello".into()));
    }
    let mut pos = 38;
    let sid_len = tls_read_u8(hs, &mut pos)? as usize;
    tls_skip(hs, &mut pos, sid_len)?;
    let cs_len = tls_read_u16(hs, &mut pos)? as usize;
    tls_skip(hs, &mut pos, cs_len)?;
    let cm_len = tls_read_u8(hs, &mut pos)? as usize;
    tls_skip(hs, &mut pos, cm_len)?;
    let ext_len = tls_read_u16(hs, &mut pos)? as usize;
    let end = pos.checked_add(ext_len).unwrap_or(hs.len()).min(hs.len());
    while pos.checked_add(4).is_some_and(|e| e <= end) {
        let et = tls_read_u16(hs, &mut pos)?;
        let el = tls_read_u16(hs, &mut pos)? as usize;
        let ext_end = pos
            .checked_add(el)
            .filter(|&e| e <= end)
            .ok_or_else(|| NebulaError::Auth("truncated TLS extension".into()))?;
        if et == 0x0033 && el >= 38 {
            return hs
                .get(pos + 6..pos + 38)
                .ok_or_else(|| NebulaError::Auth("truncated X25519 key_share".into()))?
                .try_into()
                .map_err(|_| NebulaError::Auth("truncated X25519 key_share".into()));
        }
        pos = ext_end;
    }
    Err(NebulaError::Auth(
        "missing X25519 key_share in ClientHello".into(),
    ))
}

fn parse_server_hello_x25519(hs: &[u8]) -> Result<[u8; 32]> {
    if hs.len() < 40 || hs[0] != 0x02 {
        return Err(NebulaError::Auth("invalid ServerHello".into()));
    }
    let mut pos = 38;
    let sid_len = tls_read_u8(hs, &mut pos)? as usize;
    tls_skip(hs, &mut pos, sid_len + 3)?; // sid + cipher suite (2) + compression (1)
    let ext_len = tls_read_u16(hs, &mut pos)? as usize;
    let end = pos.checked_add(ext_len).unwrap_or(hs.len()).min(hs.len());
    while pos.checked_add(4).is_some_and(|e| e <= end) {
        let et = tls_read_u16(hs, &mut pos)?;
        let el = tls_read_u16(hs, &mut pos)? as usize;
        let ext_end = pos
            .checked_add(el)
            .filter(|&e| e <= end)
            .ok_or_else(|| NebulaError::Auth("truncated TLS extension".into()))?;
        if et == 0x0033 && el >= 36 {
            return hs
                .get(pos + 4..pos + 36)
                .ok_or_else(|| NebulaError::Auth("truncated X25519 server key_share".into()))?
                .try_into()
                .map_err(|_| NebulaError::Auth("truncated X25519 server key_share".into()));
        }
        pos = ext_end;
    }
    Err(NebulaError::Auth(
        "missing X25519 key_share in ServerHello".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_server_hello_does_not_panic() {
        assert!(parse_server_hello_x25519(&[]).is_err());
        let mut short = vec![0x02; 40];
        short[38] = 32; // sid_len larger than remaining bytes
        assert!(parse_server_hello_x25519(&short).is_err());

        let mut bad_ext = vec![0x02; 44];
        bad_ext[38] = 0; // sid_len = 0
        bad_ext[42] = 0xFF;
        bad_ext[43] = 0xFF; // ext_len = 65535
        assert!(parse_server_hello_x25519(&bad_ext).is_err());
    }
}
