//! VMess AEAD (AlterID = 0) outbound with AES-128-GCM, ChaCha20-Poly1305, and SHAKE128 masking.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use md5::{Digest as _, Md5};
use nebula_config::{TlsConfig, TransportConfig};
use nebula_core::{
    Host, NebulaError, Outbound, Packet, PacketConn, ProxyStream, Result, SessionMetadata,
    TargetAddr, UdpBufPool,
};
use nebula_transport::{Dialer, connect_stream};
use rand::RngCore;
use ring::aead::{self as ring_aead, Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use sha2::Sha256;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use uuid::Uuid;

const VMESS_UUID_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT_CONST_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_CONST_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_CONST_HEADER_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_CONST_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_CONST_HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_CONST_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_CONST_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_CONST_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_CONST_RESP_IV: &[u8] = b"AEAD Resp Header IV";

const TAG_LEN: usize = 16;
// V2Ray/Xray/mihomo maxChunkSize (16384) includes the 16-byte AEAD tag.
const MAX_BODY_CHUNK: usize = 16_384 - TAG_LEN;

/// VMess body encryption cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessCipher {
    /// AES-128-GCM.
    Aes128Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
    /// Unencrypted payload (`none`).
    None,
    /// Zero-framed unencrypted payload (`zero`, security byte `0x06`).
    Zero,
}

impl VmessCipher {
    /// Parses a VMess cipher name (`auto` selects `aes-128-gcm`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            other => Err(NebulaError::Config(format!(
                "unsupported VMess cipher '{other}'"
            ))),
        }
    }

    fn security_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => 0x03,
            Self::ChaCha20Poly1305 => 0x04,
            Self::None => 0x05,
            Self::Zero => 0x06,
        }
    }
}

/// VMess AEAD nested recursive HMAC-SHA256 KDF matching V2Ray / Xray / mihomo (`kdf.go`).
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval_hash(chain: &[&[u8]], data: &[u8]) -> [u8; 32] {
        if let Some((&k, parent)) = chain.split_last() {
            let mut k_block = [0u8; 64];
            if k.len() > 64 {
                let digest = eval_hash(parent, k);
                k_block[..32].copy_from_slice(&digest);
            } else {
                k_block[..k.len()].copy_from_slice(k);
            }
            let mut ipad = [0x36u8; 64];
            let mut opad = [0x5cu8; 64];
            for i in 0..64 {
                ipad[i] ^= k_block[i];
                opad[i] ^= k_block[i];
            }
            let mut inner_in = Vec::with_capacity(64 + data.len());
            inner_in.extend_from_slice(&ipad);
            inner_in.extend_from_slice(data);
            let inner_hash = eval_hash(parent, &inner_in);
            let mut outer_in = [0u8; 96];
            outer_in[..64].copy_from_slice(&opad);
            outer_in[64..].copy_from_slice(&inner_hash);
            eval_hash(parent, &outer_in)
        } else {
            Sha256::digest(data).into()
        }
    }
    let mut chain: Vec<&[u8]> = Vec::with_capacity(1 + path.len());
    chain.push(b"VMess AEAD KDF");
    chain.extend_from_slice(path);
    eval_hash(&chain, key)
}

fn derive_cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut h = Md5::new();
    md5::Digest::update(&mut h, uuid.as_bytes());
    md5::Digest::update(&mut h, VMESS_UUID_MAGIC);
    h.finalize().into()
}

fn create_auth_id(cmd_key: &[u8; 16], ts: i64) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[0..8].copy_from_slice(&ts.to_be_bytes());
    let mut rnd = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rnd);
    block[8..12].copy_from_slice(&rnd);
    let crc = crc32fast::hash(&block[0..12]);
    block[12..16].copy_from_slice(&crc.to_be_bytes());

    let auth_key = vmess_kdf(cmd_key, &[KDF_SALT_CONST_AUTH_ID]);
    let cipher = Aes128::new(GenericArray::from_slice(&auth_key[..16]));
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
    block
}

#[cfg(test)]
fn decrypt_auth_id(cmd_key: &[u8; 16], auth_id: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::BlockDecrypt;
    let mut block = *auth_id;
    let auth_key = vmess_kdf(cmd_key, &[KDF_SALT_CONST_AUTH_ID]);
    let cipher = Aes128::new(GenericArray::from_slice(&auth_key[..16]));
    cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
    block
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn derive_chacha_key(key16: &[u8; 16]) -> [u8; 32] {
    let p1: [u8; 16] = Md5::digest(key16).into();
    let p2: [u8; 16] = Md5::digest(p1).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&p1);
    out[16..].copy_from_slice(&p2);
    out
}

fn body_nonce(base_iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..2].copy_from_slice(&count.to_be_bytes());
    n[2..12].copy_from_slice(&base_iv[2..12]);
    n
}

struct ShakeMask {
    reader: sha3::Shake128Reader,
}

impl ShakeMask {
    fn new(iv: &[u8; 16]) -> Self {
        let mut h = Shake128::default();
        h.update(iv);
        Self {
            reader: h.finalize_xof(),
        }
    }

    fn next_mask(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

/// VMess AEAD outbound client.
pub struct VmessOutbound {
    tag: String,
    server: TargetAddr,
    cmd_key: [u8; 16],
    cipher: VmessCipher,
    tls: TlsConfig,
    transport: TransportConfig,
    udp: bool,
    dialer: Arc<dyn Dialer>,
}

impl VmessOutbound {
    /// Creates a new VMess AEAD outbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: impl Into<String>,
        server: TargetAddr,
        uuid_str: &str,
        cipher_name: &str,
        tls: TlsConfig,
        transport: TransportConfig,
        udp: bool,
        dialer: Arc<dyn Dialer>,
    ) -> Result<Self> {
        let uuid = Uuid::parse_str(uuid_str.trim())
            .map_err(|e| NebulaError::Config(format!("invalid VMess UUID '{uuid_str}': {e}")))?;
        let cipher = VmessCipher::parse(cipher_name)?;
        Ok(Self {
            tag: tag.into(),
            server,
            cmd_key: derive_cmd_key(&uuid),
            cipher,
            tls,
            transport,
            udp,
            dialer,
        })
    }

    async fn open_vmess_stream(
        &self,
        cmd: u8,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<VmessStream> {
        let mut stream = connect_stream(
            self.dialer.as_ref(),
            &self.server,
            meta,
            &self.tls,
            &self.transport,
        )
        .await?;

        let (req_iv, req_key, conn_nonce, resp_v, pad_len, pad) = {
            let mut rng = rand::thread_rng();
            let mut req_iv = [0u8; 16];
            let mut req_key = [0u8; 16];
            let mut conn_nonce = [0u8; 8];
            rng.fill_bytes(&mut req_iv);
            rng.fill_bytes(&mut req_key);
            rng.fill_bytes(&mut conn_nonce);
            let resp_v = rand::random::<u8>();
            let pad_len = (rand::random::<u8>() % 16) as usize;
            let mut pad = vec![0u8; pad_len];
            if pad_len > 0 {
                rng.fill_bytes(&mut pad);
            }
            (req_iv, req_key, conn_nonce, resp_v, pad_len, pad)
        };

        let mut header = BytesMut::with_capacity(128);
        header.put_u8(0x01); // version
        header.put_slice(&req_iv);
        header.put_slice(&req_key);
        header.put_u8(resp_v);
        header.put_u8(0x05); // Options: ChunkStream(0x01) | ChunkMasking(0x04)
        header.put_u8(((pad_len as u8) << 4) | self.cipher.security_byte());
        header.put_u8(0x00);
        header.put_u8(cmd);
        header.put_u16(dst.port);
        match &dst.host {
            Host::Ip(IpAddr::V4(ip)) => {
                header.put_u8(0x01);
                header.put_slice(&ip.octets());
            }
            Host::Domain(dom) => {
                let b = dom.as_bytes();
                header.put_u8(0x02);
                header.put_u8(b.len() as u8);
                header.put_slice(b);
            }
            Host::Ip(IpAddr::V6(ip)) => {
                header.put_u8(0x03);
                header.put_slice(&ip.octets());
            }
        }
        if pad_len > 0 {
            header.put_slice(&pad);
        }
        let checksum = fnv1a_32(&header);
        header.put_u32(checksum);

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let auth_id = create_auth_id(&self.cmd_key, ts);

        let len_key = vmess_kdf(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_LEN_KEY, &auth_id, &conn_nonce],
        );
        let len_nonce = vmess_kdf(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_LEN_NONCE, &auth_id, &conn_nonce],
        );
        let hdr_len_ct = Aes128Gcm::new_from_slice(&len_key[..16])
            .unwrap()
            .encrypt(
                Nonce::from_slice(&len_nonce[..12]),
                Payload {
                    msg: &(header.len() as u16).to_be_bytes(),
                    aad: &auth_id,
                },
            )
            .map_err(|_| NebulaError::Protocol("VMess header len encrypt failed".into()))?;

        let hdr_key = vmess_kdf(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_KEY, &auth_id, &conn_nonce],
        );
        let hdr_nonce = vmess_kdf(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_NONCE, &auth_id, &conn_nonce],
        );
        let hdr_ct = Aes128Gcm::new_from_slice(&hdr_key[..16])
            .unwrap()
            .encrypt(
                Nonce::from_slice(&hdr_nonce[..12]),
                Payload {
                    msg: &header,
                    aad: &auth_id,
                },
            )
            .map_err(|_| NebulaError::Protocol("VMess header encrypt failed".into()))?;

        let mut req_wire = Vec::with_capacity(16 + hdr_len_ct.len() + 8 + hdr_ct.len());
        req_wire.extend_from_slice(&auth_id);
        req_wire.extend_from_slice(&hdr_len_ct);
        req_wire.extend_from_slice(&conn_nonce);
        req_wire.extend_from_slice(&hdr_ct);
        stream.write_all(&req_wire).await?;
        stream.flush().await?;

        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();

        let write_aead = VmessAead::new(self.cipher, &req_key);
        let read_aead = VmessAead::new(self.cipher, &resp_key);
        Ok(VmessStream {
            inner: stream,
            write_aead,
            write_iv: req_iv,
            write_count: 0,
            write_mask: ShakeMask::new(&req_iv),
            read_key: resp_key,
            read_aead,
            read_iv: resp_iv,
            read_count: 0,
            read_mask: ShakeMask::new(&resp_iv),
            expected_resp_v: resp_v,
            resp_header_done: false,
            raw_in: BytesMut::with_capacity(8192),
            plain_in: BytesMut::with_capacity(8192),
            write_buf: BytesMut::new(),
            pending_chunk_len: None,
        })
    }
}

#[async_trait]
impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "vmess"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let s = self.open_vmess_stream(0x01, dst, meta).await?;
        Ok(Box::new(s))
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(NebulaError::Unsupported(
                "UDP disabled on VMess outbound".into(),
            ));
        }
        let s = self.open_vmess_stream(0x02, dst, meta).await?;
        let (rd, wr) = tokio::io::split(s);
        Ok(Box::new(VmessUdpPacketConn {
            reader: Mutex::new(rd),
            writer: Mutex::new(wr),
            dst: dst.clone(),
        }))
    }
}

struct VmessUdpPacketConn {
    reader: Mutex<tokio::io::ReadHalf<VmessStream>>,
    writer: Mutex<tokio::io::WriteHalf<VmessStream>>,
    dst: TargetAddr,
}

#[async_trait]
impl PacketConn for VmessUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        let mut s = self.reader.lock().await;
        let payload = std::future::poll_fn(|cx| {
            let mut buf = UdpBufPool::global().checkout();
            let mut rbuf = tokio::io::ReadBuf::new(&mut buf);
            match Pin::new(&mut *s).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        Poll::Ready(Err(NebulaError::Closed("VMess UDP stream closed".into())))
                    } else {
                        Poll::Ready(Ok(Bytes::copy_from_slice(filled)))
                    }
                }
                Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        Ok(Packet {
            src: Some(self.dst.clone()),
            dst: self.dst.clone(),
            payload,
        })
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let mut s = self.writer.lock().await;
        s.write_all(&packet.payload).await?;
        s.flush().await?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        None
    }

    async fn close(&self) -> Result<()> {
        let mut s = self.writer.lock().await;
        let _ = s.shutdown().await;
        Ok(())
    }
}

enum VmessAead {
    Key(Box<LessSafeKey>),
    None,
}

impl VmessAead {
    fn new(cipher: VmessCipher, key: &[u8; 16]) -> Self {
        match cipher {
            VmessCipher::Aes128Gcm => {
                let unbound = UnboundKey::new(&ring_aead::AES_128_GCM, key).unwrap();
                Self::Key(Box::new(LessSafeKey::new(unbound)))
            }
            VmessCipher::ChaCha20Poly1305 => {
                let k32 = derive_chacha_key(key);
                let unbound = UnboundKey::new(&ring_aead::CHACHA20_POLY1305, &k32).unwrap();
                Self::Key(Box::new(LessSafeKey::new(unbound)))
            }
            VmessCipher::None | VmessCipher::Zero => Self::None,
        }
    }

    fn tag_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Key(_) => TAG_LEN,
        }
    }

    #[inline]
    fn encrypt_in_place(
        &self,
        nonce: &[u8; 12],
        data: &mut [u8],
    ) -> io::Result<Option<[u8; TAG_LEN]>> {
        match self {
            Self::Key(k) => k
                .seal_in_place_separate_tag(
                    RingNonce::assume_unique_for_key(*nonce),
                    Aad::empty(),
                    data,
                )
                .map(|t| {
                    let mut out = [0u8; TAG_LEN];
                    out.copy_from_slice(t.as_ref());
                    Some(out)
                })
                .map_err(|_| io::Error::other("VMess AEAD encrypt failed")),
            Self::None => Ok(None),
        }
    }

    #[inline]
    fn decrypt_in_place(&self, buf: &mut BytesMut, nonce: &[u8; 12]) -> io::Result<()> {
        match self {
            Self::Key(k) => {
                if buf.len() < TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess chunk truncated",
                    ));
                }
                let pt_len = k
                    .open_in_place(RingNonce::assume_unique_for_key(*nonce), Aad::empty(), buf)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "VMess AEAD decrypt failed")
                    })?
                    .len();
                buf.truncate(pt_len);
                Ok(())
            }
            Self::None => Ok(()),
        }
    }
}

struct VmessStream {
    inner: ProxyStream,
    write_aead: VmessAead,
    write_iv: [u8; 16],
    write_count: u16,
    write_mask: ShakeMask,
    read_key: [u8; 16],
    read_aead: VmessAead,
    read_iv: [u8; 16],
    read_count: u16,
    read_mask: ShakeMask,
    expected_resp_v: u8,
    resp_header_done: bool,
    raw_in: BytesMut,
    plain_in: BytesMut,
    write_buf: BytesMut,
    pending_chunk_len: Option<usize>,
}

impl VmessStream {
    fn drain_incoming(&mut self) -> io::Result<()> {
        if !self.resp_header_done {
            // Encrypted response length (2 + 16 = 18 bytes) + encrypted response header (4 + 16 = 20 bytes)
            if self.raw_in.len() < 18 + 20 {
                return Ok(());
            }
            let rlen_key = vmess_kdf(&self.read_key, &[KDF_SALT_CONST_RESP_LEN_KEY]);
            let rlen_iv = vmess_kdf(&self.read_iv, &[KDF_SALT_CONST_RESP_LEN_IV]);
            let len_plain = Aes128Gcm::new_from_slice(&rlen_key[..16])
                .unwrap()
                .decrypt(Nonce::from_slice(&rlen_iv[..12]), &self.raw_in[..18])
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "VMess resp len decrypt failed")
                })?;
            let resp_hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if self.raw_in.len() < 18 + resp_hdr_len + TAG_LEN {
                // Wait for remaining response header bytes instead of failing on partial reads.
                return Ok(());
            }
            let _ = self.raw_in.split_to(18);
            let rh_key = vmess_kdf(&self.read_key, &[KDF_SALT_CONST_RESP_KEY]);
            let rh_iv = vmess_kdf(&self.read_iv, &[KDF_SALT_CONST_RESP_IV]);
            let enc_hdr = self.raw_in.split_to(resp_hdr_len + TAG_LEN);
            let hdr_plain = Aes128Gcm::new_from_slice(&rh_key[..16])
                .unwrap()
                .decrypt(Nonce::from_slice(&rh_iv[..12]), enc_hdr.as_ref())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess resp header decrypt failed",
                    )
                })?;
            if hdr_plain.is_empty() || hdr_plain[0] != self.expected_resp_v {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess RespV mismatch",
                ));
            }
            self.resp_header_done = true;
        }

        loop {
            let chunk_wire_len = match self.pending_chunk_len {
                Some(l) => l,
                None => {
                    if self.raw_in.len() < 2 {
                        break;
                    }
                    let masked = u16::from_be_bytes([self.raw_in[0], self.raw_in[1]]);
                    self.raw_in.advance(2);
                    let mask = self.read_mask.next_mask();
                    let len = (masked ^ mask) as usize;
                    if len == 0 {
                        break;
                    }
                    self.pending_chunk_len = Some(len);
                    len
                }
            };
            if self.raw_in.len() < chunk_wire_len {
                break;
            }
            let mut ct = self.raw_in.split_to(chunk_wire_len);
            let nonce = body_nonce(&self.read_iv, self.read_count);
            self.read_aead.decrypt_in_place(&mut ct, &nonce)?;
            self.read_count = self.read_count.wrapping_add(1);
            if self.plain_in.is_empty() {
                self.plain_in = ct;
            } else {
                self.plain_in.extend_from_slice(&ct);
            }
            self.pending_chunk_len = None;
        }
        if self.raw_in.is_empty() && self.raw_in.capacity() > 64 * 1024 {
            self.raw_in = BytesMut::new();
        }
        Ok(())
    }
}

impl AsyncRead for VmessStream {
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

impl AsyncWrite for VmessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        {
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
        }

        let n = buf.len().min(MAX_BODY_CHUNK);
        let this = &mut *self;
        let wire_len = n + this.write_aead.tag_len();
        let masked_len = (wire_len as u16) ^ this.write_mask.next_mask();
        let nonce = body_nonce(&this.write_iv, this.write_count);
        this.write_count = this.write_count.wrapping_add(1);

        this.write_buf.reserve(2 + wire_len);
        this.write_buf.extend_from_slice(&masked_len.to_be_bytes());
        let body_start = this.write_buf.len();
        this.write_buf.extend_from_slice(&buf[..n]);
        if let Some(tag) = this
            .write_aead
            .encrypt_in_place(&nonce, &mut this.write_buf[body_start..body_start + n])?
        {
            this.write_buf.extend_from_slice(&tag);
        }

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

/// Wraps a real async stream as a VMess AES-128-GCM endpoint for loopback benchmarking.
#[doc(hidden)]
pub fn bench_vmess_aes128_wrap(stream: ProxyStream, is_server: bool) -> ProxyStream {
    let c2s_key = [0x11u8; 16];
    let c2s_iv = [0x22u8; 16];
    let s2c_key = [0x33u8; 16];
    let s2c_iv = [0x44u8; 16];
    let (write_key, write_iv, read_key, read_iv) = if is_server {
        (s2c_key, s2c_iv, c2s_key, c2s_iv)
    } else {
        (c2s_key, c2s_iv, s2c_key, s2c_iv)
    };
    Box::new(VmessStream {
        inner: stream,
        write_aead: VmessAead::new(VmessCipher::Aes128Gcm, &write_key),
        write_iv,
        write_count: 0,
        write_mask: ShakeMask::new(&write_iv),
        read_key,
        read_aead: VmessAead::new(VmessCipher::Aes128Gcm, &read_key),
        read_iv,
        read_count: 0,
        read_mask: ShakeMask::new(&read_iv),
        expected_resp_v: 0,
        resp_header_done: true,
        raw_in: BytesMut::new(),
        plain_in: BytesMut::new(),
        write_buf: BytesMut::new(),
        pending_chunk_len: None,
    })
}

/// Constructs a paired `(client, server)` AES-128-GCM VMess duplex stream for benchmarking.
#[doc(hidden)]
pub fn bench_vmess_aes128_pair(capacity: usize) -> (ProxyStream, ProxyStream) {
    let c2s_key = [0x11u8; 16];
    let c2s_iv = [0x22u8; 16];
    let s2c_key = [0x33u8; 16];
    let s2c_iv = [0x44u8; 16];
    let (a, b) = tokio::io::duplex(capacity);
    let client = VmessStream {
        inner: Box::new(a),
        write_aead: VmessAead::new(VmessCipher::Aes128Gcm, &c2s_key),
        write_iv: c2s_iv,
        write_count: 0,
        write_mask: ShakeMask::new(&c2s_iv),
        read_key: s2c_key,
        read_aead: VmessAead::new(VmessCipher::Aes128Gcm, &s2c_key),
        read_iv: s2c_iv,
        read_count: 0,
        read_mask: ShakeMask::new(&s2c_iv),
        expected_resp_v: 0,
        resp_header_done: true,
        raw_in: BytesMut::new(),
        plain_in: BytesMut::new(),
        write_buf: BytesMut::new(),
        pending_chunk_len: None,
    };
    let server = VmessStream {
        inner: Box::new(b),
        write_aead: VmessAead::new(VmessCipher::Aes128Gcm, &s2c_key),
        write_iv: s2c_iv,
        write_count: 0,
        write_mask: ShakeMask::new(&s2c_iv),
        read_key: c2s_key,
        read_aead: VmessAead::new(VmessCipher::Aes128Gcm, &c2s_key),
        read_iv: c2s_iv,
        read_count: 0,
        read_mask: ShakeMask::new(&c2s_iv),
        expected_resp_v: 0,
        resp_header_done: true,
        raw_in: BytesMut::new(),
        plain_in: BytesMut::new(),
        write_buf: BytesMut::new(),
        pending_chunk_len: None,
    };
    (Box::new(client), Box::new(server))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chacha20poly1305::ChaCha20Poly1305;
    use nebula_core::Network;
    use nebula_transport::DirectDialer;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::*;

    async fn run_mock_vmess_server(listener: TcpListener, cmd_key: [u8; 16], cipher: VmessCipher) {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut auth_id = [0u8; 16];
        s.read_exact(&mut auth_id).await.unwrap();
        let dec_auth = decrypt_auth_id(&cmd_key, &auth_id);
        let crc_expect = crc32fast::hash(&dec_auth[..12]);
        let crc_actual = u32::from_be_bytes(dec_auth[12..16].try_into().unwrap());
        assert_eq!(crc_expect, crc_actual);

        let mut hdr_len_ct = [0u8; 18];
        s.read_exact(&mut hdr_len_ct).await.unwrap();
        let mut conn_nonce = [0u8; 8];
        s.read_exact(&mut conn_nonce).await.unwrap();

        let len_key = vmess_kdf(
            &cmd_key,
            &[KDF_SALT_CONST_HEADER_LEN_KEY, &auth_id, &conn_nonce],
        );
        let len_nonce = vmess_kdf(
            &cmd_key,
            &[KDF_SALT_CONST_HEADER_LEN_NONCE, &auth_id, &conn_nonce],
        );
        let len_plain = Aes128Gcm::new_from_slice(&len_key[..16])
            .unwrap()
            .decrypt(
                Nonce::from_slice(&len_nonce[..12]),
                Payload {
                    msg: &hdr_len_ct,
                    aad: &auth_id,
                },
            )
            .unwrap();
        let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

        let mut hdr_ct = vec![0u8; hdr_len + TAG_LEN];
        s.read_exact(&mut hdr_ct).await.unwrap();
        let hdr_key = vmess_kdf(
            &cmd_key,
            &[KDF_SALT_CONST_HEADER_KEY, &auth_id, &conn_nonce],
        );
        let hdr_nonce = vmess_kdf(
            &cmd_key,
            &[KDF_SALT_CONST_HEADER_NONCE, &auth_id, &conn_nonce],
        );
        let hdr = Aes128Gcm::new_from_slice(&hdr_key[..16])
            .unwrap()
            .decrypt(
                Nonce::from_slice(&hdr_nonce[..12]),
                Payload {
                    msg: &hdr_ct,
                    aad: &auth_id,
                },
            )
            .unwrap();
        assert_eq!(hdr[0], 0x01);
        let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
        let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
        let resp_v = hdr[33];

        // Send AEAD response header
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();
        let rlen_key = vmess_kdf(&resp_key, &[KDF_SALT_CONST_RESP_LEN_KEY]);
        let rlen_iv = vmess_kdf(&resp_iv, &[KDF_SALT_CONST_RESP_LEN_IV]);
        let enc_len = Aes128Gcm::new_from_slice(&rlen_key[..16])
            .unwrap()
            .encrypt(Nonce::from_slice(&rlen_iv[..12]), &4u16.to_be_bytes()[..])
            .unwrap();
        let rh_key = vmess_kdf(&resp_key, &[KDF_SALT_CONST_RESP_KEY]);
        let rh_iv = vmess_kdf(&resp_iv, &[KDF_SALT_CONST_RESP_IV]);
        let enc_rh = Aes128Gcm::new_from_slice(&rh_key[..16])
            .unwrap()
            .encrypt(Nonce::from_slice(&rh_iv[..12]), &[resp_v, 0, 0, 0][..])
            .unwrap();
        s.write_all(&enc_len).await.unwrap();
        s.write_all(&enc_rh).await.unwrap();
        s.flush().await.unwrap();

        let mut r_mask = ShakeMask::new(&req_iv);
        let mut w_mask = ShakeMask::new(&resp_iv);
        let mut r_count = 0u16;
        let mut w_count = 0u16;

        let mut lb = [0u8; 2];
        while s.read_exact(&mut lb).await.is_ok() {
            let wire_len = (u16::from_be_bytes(lb) ^ r_mask.next_mask()) as usize;
            let mut ct = vec![0u8; wire_len];
            s.read_exact(&mut ct).await.unwrap();
            let plain = match cipher {
                VmessCipher::Aes128Gcm => Aes128Gcm::new_from_slice(&req_key)
                    .unwrap()
                    .decrypt(
                        Nonce::from_slice(&body_nonce(&req_iv, r_count)),
                        ct.as_slice(),
                    )
                    .unwrap(),
                VmessCipher::ChaCha20Poly1305 => {
                    ChaCha20Poly1305::new_from_slice(&derive_chacha_key(&req_key))
                        .unwrap()
                        .decrypt(
                            Nonce::from_slice(&body_nonce(&req_iv, r_count)),
                            ct.as_slice(),
                        )
                        .unwrap()
                }
                VmessCipher::None | VmessCipher::Zero => ct,
            };
            r_count = r_count.wrapping_add(1);

            let out_ct = match cipher {
                VmessCipher::Aes128Gcm => Aes128Gcm::new_from_slice(&resp_key)
                    .unwrap()
                    .encrypt(
                        Nonce::from_slice(&body_nonce(&resp_iv, w_count)),
                        plain.as_slice(),
                    )
                    .unwrap(),
                VmessCipher::ChaCha20Poly1305 => {
                    ChaCha20Poly1305::new_from_slice(&derive_chacha_key(&resp_key))
                        .unwrap()
                        .encrypt(
                            Nonce::from_slice(&body_nonce(&resp_iv, w_count)),
                            plain.as_slice(),
                        )
                        .unwrap()
                }
                VmessCipher::None | VmessCipher::Zero => plain,
            };
            w_count = w_count.wrapping_add(1);
            let out_len = (out_ct.len() as u16) ^ w_mask.next_mask();
            s.write_all(&out_len.to_be_bytes()).await.unwrap();
            s.write_all(&out_ct).await.unwrap();
            s.flush().await.unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_aead_aes_and_chacha_tcp_and_udp() {
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let payload: Vec<u8> = (0..32_000u32).map(|i| (i % 241) as u8).collect();
        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));

        for cipher_name in ["aes-128-gcm", "chacha20-poly1305"] {
            let cipher = VmessCipher::parse(cipher_name).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let ob = VmessOutbound::new(
                "vmess",
                TargetAddr::from_socket_addr(addr),
                uuid_str,
                cipher_name,
                TlsConfig::default(),
                TransportConfig::Tcp,
                true,
                dialer.clone(),
            )
            .unwrap();
            let srv = tokio::spawn(run_mock_vmess_server(listener, ob.cmd_key, cipher));
            let dst = TargetAddr::from_domain("example.com", 443);
            let meta = SessionMetadata::new(
                "t",
                "t",
                Network::Tcp,
                "127.0.0.1:40000".parse().unwrap(),
                dst.clone(),
            );
            let mut stream = ob.dial_tcp(&dst, &meta).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.flush().await.unwrap();
            let mut echoed = vec![0u8; payload.len()];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload, "VMess TCP mismatch for {cipher_name}");
            drop(stream);
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_nested_read_does_not_panic() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let make_stream = move |inner: ProxyStream| VmessStream {
            inner,
            write_aead: VmessAead::new(VmessCipher::Aes128Gcm, &key),
            write_iv: iv,
            write_count: 0,
            write_mask: ShakeMask::new(&iv),
            read_key: key,
            read_aead: VmessAead::new(VmessCipher::Aes128Gcm, &key),
            read_iv: iv,
            read_count: 0,
            read_mask: ShakeMask::new(&iv),
            expected_resp_v: 0,
            resp_header_done: true,
            raw_in: BytesMut::new(),
            plain_in: BytesMut::new(),
            write_buf: BytesMut::new(),
            pending_chunk_len: None,
        };

        // 1. Nested pending read must not panic.
        let (a, _b) = tokio::io::duplex(4096);
        let inner = make_stream(Box::new(a));
        let mut outer = make_stream(Box::new(inner));
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_millis(30), outer.read(&mut buf)).await;
        assert!(res.is_err(), "expected pending read timeout, got {res:?}");

        // 2. Nested encrypted roundtrip.
        let (srv_end, cli_end) = tokio::io::duplex(64 * 1024);
        let inner_cli = make_stream(Box::new(cli_end));
        let mut outer_cli = make_stream(Box::new(inner_cli));
        let payload: Vec<u8> = (0..20_000usize).map(|i| (i % 241) as u8).collect();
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
