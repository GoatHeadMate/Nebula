//! Local loopback benchmark server providing plain TCP echo/bulk, Shadowsocks AES-256-GCM,
//! VMess AEAD AES-128-GCM, and mock UDP DNS so Nebula and mihomo can be compared head-to-head
//! against identical Release-mode server implementations.

use std::sync::Arc;

use aes::Aes128;
use aes::cipher::{BlockDecrypt, generic_array::GenericArray};
use aes_gcm::aead::{AeadInPlace, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use sha2::Sha256;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use uuid::Uuid;

const TAG_LEN: usize = 16;
const MAX_SS_CHUNK: usize = 0x3FFF;
// V2Ray/Xray/mihomo maxChunkSize (16384) includes the 16-byte AEAD tag.
const MAX_VMESS_CHUNK: usize = 16_384 - TAG_LEN;
const VMESS_UUID_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_HDR_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_HDR_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_HDR_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_HDR_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const KDF_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_RESP_IV: &[u8] = b"AEAD Resp Header IV";

fn parse_arg(args: &[String], flag: &str, default: &str) -> String {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .unwrap_or_else(|| default.to_string())
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        if !prev.is_empty() {
            md5::Digest::update(&mut h, &prev);
        }
        md5::Digest::update(&mut h, password);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

fn ss_subkey(master_key: &[u8], salt: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut okm = [0u8; 32];
    hk.expand(b"ss-subkey", &mut okm).expect("hkdf expand");
    okm
}

#[inline]
fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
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

fn vmess_cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut h = Md5::new();
    md5::Digest::update(&mut h, uuid.as_bytes());
    md5::Digest::update(&mut h, VMESS_UUID_MAGIC);
    h.finalize().into()
}

fn body_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..2].copy_from_slice(&count.to_be_bytes());
    n[2..12].copy_from_slice(&iv[2..12]);
    n
}

struct ShakeMask(sha3::Shake128Reader);
impl ShakeMask {
    fn new(iv: &[u8; 16]) -> Self {
        let mut h = Shake128::default();
        h.update(iv);
        Self(h.finalize_xof())
    }
    fn next_mask(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.0.read(&mut b);
        u16::from_be_bytes(b)
    }
}

fn skip_socks5_addr(data: &[u8]) -> Option<usize> {
    if data.is_empty() {
        return None;
    }
    match data[0] {
        1 => (data.len() >= 7).then_some(7),
        4 => (data.len() >= 19).then_some(19),
        3 => {
            if data.len() < 2 {
                return None;
            }
            let len = data[1] as usize;
            (data.len() >= 2 + len + 2).then_some(2 + len + 2)
        }
        _ => None,
    }
}

async fn drain_peer_close<R: AsyncRead + Unpin>(mut r: R) {
    let mut tmp = [0u8; 64];
    let _ = tokio::time::timeout(std::time::Duration::from_millis(300), r.read(&mut tmp)).await;
}

async fn handle_plain_cmd<R, W>(mut r: R, mut w: W, initial: &[u8], bulk_buf: Arc<Vec<u8>>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut pending = initial.to_vec();
    while pending.is_empty() {
        let mut b = [0u8; 64];
        match r.read(&mut b).await {
            Ok(0) | Err(_) => return,
            Ok(n) => pending.extend_from_slice(&b[..n]),
        }
    }
    match pending[0] {
        b'D' => {
            // Download: 'D' + u32_be(num_64k_chunks)
            while pending.len() < 5 {
                let mut b = [0u8; 16];
                match r.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => pending.extend_from_slice(&b[..n]),
                }
            }
            let chunks = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as u64;
            let total = chunks * bulk_buf.len() as u64;
            let mut sent = 0u64;
            while sent < total {
                let n = ((total - sent) as usize).min(bulk_buf.len());
                if w.write_all(&bulk_buf[..n]).await.is_err() {
                    return;
                }
                sent += n as u64;
            }
            let _ = w.flush().await;
            let _ = w.shutdown().await;
            drain_peer_close(r).await;
        }
        b'F' => {
            // Client-timed continuous flood: streams until client closes socket.
            while w.write_all(&bulk_buf[..]).await.is_ok() {}
        }
        b'S' => {
            // Sustained download: 'S' + u32_be(duration_ms), stops when peer closes or timer expires
            while pending.len() < 5 {
                let mut b = [0u8; 16];
                match r.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => pending.extend_from_slice(&b[..n]),
                }
            }
            let dur_ms = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as u64;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(dur_ms);
            while tokio::time::Instant::now() < deadline {
                if w.write_all(&bulk_buf[..]).await.is_err() {
                    return;
                }
            }
            let _ = w.flush().await;
            let _ = w.shutdown().await;
            drain_peer_close(r).await;
        }
        b'I' => {
            // Idle connection: stay open until client closes
            let mut b = [0u8; 64];
            loop {
                match r.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        }
        _ => {
            // Echo
            if w.write_all(&pending).await.is_err() {
                return;
            }
            let _ = w.flush().await;
            let mut b = [0u8; 4096];
            while let Ok(n) = r.read(&mut b).await {
                if n == 0 || w.write_all(&b[..n]).await.is_err() {
                    break;
                }
                let _ = w.flush().await;
            }
        }
    }
}

async fn handle_ss_client(mut s: TcpStream, master_key: [u8; 32], bulk_buf: Arc<Vec<u8>>) {
    let _ = s.set_nodelay(true);
    let mut req_salt = [0u8; 32];
    if s.read_exact(&mut req_salt).await.is_err() {
        return;
    }
    let read_key = ss_subkey(&master_key, &req_salt);
    let read_aead = Aes256Gcm::new_from_slice(&read_key).unwrap();
    let mut read_nonce = [0u8; 12];

    let mut read_chunk = async |s: &mut TcpStream| -> Option<Vec<u8>> {
        let mut len_buf = [0u8; 2 + TAG_LEN];
        s.read_exact(&mut len_buf).await.ok()?;
        let mut l = len_buf.to_vec();
        read_aead
            .decrypt_in_place(Nonce::from_slice(&read_nonce), b"", &mut l)
            .ok()?;
        inc_nonce_le(&mut read_nonce);
        let body_len = u16::from_be_bytes([l[0], l[1]]) as usize;
        let mut body = vec![0u8; body_len + TAG_LEN];
        s.read_exact(&mut body).await.ok()?;
        read_aead
            .decrypt_in_place(Nonce::from_slice(&read_nonce), b"", &mut body)
            .ok()?;
        inc_nonce_le(&mut read_nonce);
        Some(body)
    };

    let Some(first) = read_chunk(&mut s).await else {
        return;
    };
    let Some(addr_len) = skip_socks5_addr(&first) else {
        return;
    };
    let mut pending = first[addr_len..].to_vec();
    if pending.is_empty() {
        let Some(cmd_chunk) = read_chunk(&mut s).await else {
            return;
        };
        pending = cmd_chunk;
    }

    let mut resp_salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut resp_salt);
    let write_key = ss_subkey(&master_key, &resp_salt);
    let write_aead = Aes256Gcm::new_from_slice(&write_key).unwrap();
    let mut write_nonce = [0u8; 12];
    if s.write_all(&resp_salt).await.is_err() {
        return;
    }

    let mut frame_buf = Vec::with_capacity(2 + TAG_LEN + MAX_SS_CHUNK + TAG_LEN);
    let write_ss = async |s: &mut TcpStream,
                          frame_buf: &mut Vec<u8>,
                          write_nonce: &mut [u8; 12],
                          data: &[u8]|
           -> bool {
        let mut off = 0;
        while off < data.len() {
            let end = (off + MAX_SS_CHUNK).min(data.len());
            let chunk = &data[off..end];
            frame_buf.clear();
            frame_buf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            let tag = write_aead
                .encrypt_in_place_detached(Nonce::from_slice(write_nonce), b"", &mut frame_buf[..2])
                .unwrap();
            frame_buf.extend_from_slice(&tag);
            inc_nonce_le(write_nonce);
            let body_start = frame_buf.len();
            frame_buf.extend_from_slice(chunk);
            let tag2 = write_aead
                .encrypt_in_place_detached(
                    Nonce::from_slice(write_nonce),
                    b"",
                    &mut frame_buf[body_start..],
                )
                .unwrap();
            frame_buf.extend_from_slice(&tag2);
            inc_nonce_le(write_nonce);
            if s.write_all(frame_buf).await.is_err() {
                return false;
            }
            off = end;
        }
        true
    };

    if pending[0] == b'D' {
        while pending.len() < 5 {
            let Some(more) = read_chunk(&mut s).await else {
                return;
            };
            pending.extend_from_slice(&more);
        }
        let chunks = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as u64;
        for _ in 0..chunks {
            if !write_ss(&mut s, &mut frame_buf, &mut write_nonce, &bulk_buf).await {
                return;
            }
        }
        let _ = s.flush().await;
        let _ = s.shutdown().await;
        drain_peer_close(&mut s).await;
    } else if pending[0] == b'F' {
        while write_ss(&mut s, &mut frame_buf, &mut write_nonce, &bulk_buf).await {}
    } else if pending[0] == b'S' {
        while pending.len() < 5 {
            let Some(more) = read_chunk(&mut s).await else {
                return;
            };
            pending.extend_from_slice(&more);
        }
        let dur_ms = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as u64;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(dur_ms);
        while tokio::time::Instant::now() < deadline {
            if !write_ss(&mut s, &mut frame_buf, &mut write_nonce, &bulk_buf).await {
                return;
            }
        }
        let _ = s.flush().await;
        let _ = s.shutdown().await;
        drain_peer_close(&mut s).await;
    } else {
        let _ = write_ss(&mut s, &mut frame_buf, &mut write_nonce, &pending).await;
        let _ = s.flush().await;
        while let Some(more) = read_chunk(&mut s).await {
            if !write_ss(&mut s, &mut frame_buf, &mut write_nonce, &more).await {
                return;
            }
            let _ = s.flush().await;
        }
    }
}

async fn handle_vmess_client(mut s: TcpStream, cmd_key: [u8; 16], bulk_buf: Arc<Vec<u8>>) {
    let _ = s.set_nodelay(true);
    let mut auth_id = [0u8; 16];
    if s.read_exact(&mut auth_id).await.is_err() {
        return;
    }
    let mut dec_auth = auth_id;
    let auth_key = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    Aes128::new(GenericArray::from_slice(&auth_key[..16]))
        .decrypt_block(GenericArray::from_mut_slice(&mut dec_auth));
    if crc32fast::hash(&dec_auth[..12]) != u32::from_be_bytes(dec_auth[12..16].try_into().unwrap())
    {
        return;
    }

    let mut hdr_len_ct = [0u8; 18];
    let mut conn_nonce = [0u8; 8];
    if s.read_exact(&mut hdr_len_ct).await.is_err() || s.read_exact(&mut conn_nonce).await.is_err()
    {
        return;
    }
    let len_key = vmess_kdf(&cmd_key, &[KDF_HDR_LEN_KEY, &auth_id, &conn_nonce]);
    let len_nonce = vmess_kdf(&cmd_key, &[KDF_HDR_LEN_NONCE, &auth_id, &conn_nonce]);
    let Ok(len_plain) = aes_gcm::aead::Aead::decrypt(
        &Aes128Gcm::new_from_slice(&len_key[..16]).unwrap(),
        Nonce::from_slice(&len_nonce[..12]),
        Payload {
            msg: &hdr_len_ct,
            aad: &auth_id,
        },
    ) else {
        return;
    };
    let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    let mut hdr_ct = vec![0u8; hdr_len + TAG_LEN];
    if s.read_exact(&mut hdr_ct).await.is_err() {
        return;
    }
    let hdr_key = vmess_kdf(&cmd_key, &[KDF_HDR_KEY, &auth_id, &conn_nonce]);
    let hdr_nonce = vmess_kdf(&cmd_key, &[KDF_HDR_NONCE, &auth_id, &conn_nonce]);
    let Ok(hdr) = aes_gcm::aead::Aead::decrypt(
        &Aes128Gcm::new_from_slice(&hdr_key[..16]).unwrap(),
        Nonce::from_slice(&hdr_nonce[..12]),
        Payload {
            msg: &hdr_ct,
            aad: &auth_id,
        },
    ) else {
        return;
    };
    if hdr.len() < 36 || hdr[0] != 0x01 {
        return;
    }
    let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
    let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
    let resp_v = hdr[33];

    let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
    let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();
    let rlen_key = vmess_kdf(&resp_key, &[KDF_RESP_LEN_KEY]);
    let rlen_iv = vmess_kdf(&resp_iv, &[KDF_RESP_LEN_IV]);
    let enc_len = aes_gcm::aead::Aead::encrypt(
        &Aes128Gcm::new_from_slice(&rlen_key[..16]).unwrap(),
        Nonce::from_slice(&rlen_iv[..12]),
        &4u16.to_be_bytes()[..],
    )
    .unwrap();
    let rh_key = vmess_kdf(&resp_key, &[KDF_RESP_KEY]);
    let rh_iv = vmess_kdf(&resp_iv, &[KDF_RESP_IV]);
    let enc_rh = aes_gcm::aead::Aead::encrypt(
        &Aes128Gcm::new_from_slice(&rh_key[..16]).unwrap(),
        Nonce::from_slice(&rh_iv[..12]),
        &[resp_v, 0, 0, 0][..],
    )
    .unwrap();
    if s.write_all(&enc_len).await.is_err() || s.write_all(&enc_rh).await.is_err() {
        return;
    }
    let _ = s.flush().await;

    let mut r_mask = ShakeMask::new(&req_iv);
    let mut w_mask = ShakeMask::new(&resp_iv);
    let r_aead = Aes128Gcm::new_from_slice(&req_key).unwrap();
    let w_aead = Aes128Gcm::new_from_slice(&resp_key).unwrap();
    let mut r_count = 0u16;
    let mut w_count = 0u16;

    let mut read_body = async |s: &mut TcpStream| -> Option<Vec<u8>> {
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).await.ok()?;
        let wire_len = (u16::from_be_bytes(lb) ^ r_mask.next_mask()) as usize;
        if wire_len < TAG_LEN {
            return None;
        }
        let mut ct = vec![0u8; wire_len];
        s.read_exact(&mut ct).await.ok()?;
        r_aead
            .decrypt_in_place(
                Nonce::from_slice(&body_nonce(&req_iv, r_count)),
                b"",
                &mut ct,
            )
            .ok()?;
        r_count = r_count.wrapping_add(1);
        Some(ct)
    };

    let mut frame_buf = Vec::with_capacity(2 + MAX_VMESS_CHUNK + TAG_LEN);
    let write_vmess = async |s: &mut TcpStream,
                             frame_buf: &mut Vec<u8>,
                             w_mask: &mut ShakeMask,
                             w_count: &mut u16,
                             data: &[u8]|
           -> bool {
        let mut off = 0;
        while off < data.len() {
            let end = (off + MAX_VMESS_CHUNK).min(data.len());
            let chunk = &data[off..end];
            let wire_len = ((chunk.len() + TAG_LEN) as u16) ^ w_mask.next_mask();
            frame_buf.clear();
            frame_buf.extend_from_slice(&wire_len.to_be_bytes());
            frame_buf.extend_from_slice(chunk);
            let tag = w_aead
                .encrypt_in_place_detached(
                    Nonce::from_slice(&body_nonce(&resp_iv, *w_count)),
                    b"",
                    &mut frame_buf[2..],
                )
                .unwrap();
            frame_buf.extend_from_slice(&tag);
            *w_count = w_count.wrapping_add(1);
            if s.write_all(frame_buf).await.is_err() {
                return false;
            }
            off = end;
        }
        true
    };

    let Some(mut pending) = read_body(&mut s).await else {
        return;
    };
    if pending.is_empty() {
        return;
    }
    if pending[0] == b'D' {
        while pending.len() < 5 {
            let Some(more) = read_body(&mut s).await else {
                return;
            };
            pending.extend_from_slice(&more);
        }
        let chunks = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as u64;
        for _ in 0..chunks {
            if !write_vmess(&mut s, &mut frame_buf, &mut w_mask, &mut w_count, &bulk_buf).await {
                return;
            }
        }
        let _ = s.flush().await;
        let _ = s.shutdown().await;
        drain_peer_close(&mut s).await;
    } else if pending[0] == b'F' {
        while write_vmess(&mut s, &mut frame_buf, &mut w_mask, &mut w_count, &bulk_buf).await {}
    } else if pending[0] == b'S' {
        while pending.len() < 5 {
            let Some(more) = read_body(&mut s).await else {
                return;
            };
            pending.extend_from_slice(&more);
        }
        let dur_ms = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as u64;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(dur_ms);
        while tokio::time::Instant::now() < deadline {
            if !write_vmess(&mut s, &mut frame_buf, &mut w_mask, &mut w_count, &bulk_buf).await {
                return;
            }
        }
        let _ = s.flush().await;
        let _ = s.shutdown().await;
        drain_peer_close(&mut s).await;
    } else {
        let _ = write_vmess(&mut s, &mut frame_buf, &mut w_mask, &mut w_count, &pending).await;
        let _ = s.flush().await;
        while let Some(more) = read_body(&mut s).await {
            if !write_vmess(&mut s, &mut frame_buf, &mut w_mask, &mut w_count, &more).await {
                return;
            }
            let _ = s.flush().await;
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let plain_addr = parse_arg(&args, "--plain", "127.0.0.1:0");
    let ss_addr = parse_arg(&args, "--ss", "127.0.0.1:0");
    let ss_pass = parse_arg(&args, "--ss-pass", "bench-ss-password-2026");
    let vmess_addr = parse_arg(&args, "--vmess", "127.0.0.1:0");
    let vmess_uuid_str = parse_arg(
        &args,
        "--vmess-uuid",
        "b831381d-6324-4d53-ad4f-8cda48b30811",
    );
    let dns_addr = parse_arg(&args, "--dns", "127.0.0.1:0");
    let dns_tcp_addr = parse_arg(&args, "--dns-tcp", "127.0.0.1:0");

    let bulk_buf = Arc::new(vec![0x5Au8; 64 * 1024]);
    let ss_key: [u8; 32] = evp_bytes_to_key(ss_pass.as_bytes(), 32).try_into().unwrap();
    let vmess_uuid = Uuid::parse_str(&vmess_uuid_str).expect("valid UUID");
    let cmd_key = vmess_cmd_key(&vmess_uuid);

    let plain_l = TcpListener::bind(&plain_addr).await.unwrap();
    let ss_l = TcpListener::bind(&ss_addr).await.unwrap();
    let vmess_l = TcpListener::bind(&vmess_addr).await.unwrap();
    let dns_s = UdpSocket::bind(&dns_addr).await.unwrap();
    let dns_tcp_l = TcpListener::bind(&dns_tcp_addr).await.unwrap();

    println!(
        "{}",
        serde_json_line(
            plain_l.local_addr().unwrap(),
            ss_l.local_addr().unwrap(),
            vmess_l.local_addr().unwrap(),
            dns_s.local_addr().unwrap(),
            dns_tcp_l.local_addr().unwrap(),
        )
    );

    let b1 = Arc::clone(&bulk_buf);
    let plain_task = tokio::spawn(async move {
        while let Ok((s, _)) = plain_l.accept().await {
            let _ = s.set_nodelay(true);
            let b = Arc::clone(&b1);
            tokio::spawn(async move {
                let (r, w) = s.into_split();
                handle_plain_cmd(r, w, &[], b).await;
            });
        }
    });

    let b2 = Arc::clone(&bulk_buf);
    let ss_task = tokio::spawn(async move {
        while let Ok((s, _)) = ss_l.accept().await {
            let b = Arc::clone(&b2);
            tokio::spawn(handle_ss_client(s, ss_key, b));
        }
    });

    let b3 = Arc::clone(&bulk_buf);
    let vmess_task = tokio::spawn(async move {
        while let Ok((s, _)) = vmess_l.accept().await {
            let b = Arc::clone(&b3);
            tokio::spawn(handle_vmess_client(s, cmd_key, b));
        }
    });

    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = dns_s.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut pos = 12;
            while pos < n && buf[pos] != 0 {
                pos += 1 + buf[pos] as usize;
            }
            let qend = (pos + 5).min(n);
            let mut resp = Vec::with_capacity(qend + 16);
            resp.extend_from_slice(&buf[0..2]);
            resp.extend_from_slice(&[0x81, 0x80]);
            resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
            resp.extend_from_slice(&buf[12..qend]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x58, 0x00, 0x04, 127, 0, 0,
                1,
            ]);
            let _ = dns_s.send_to(&resp, peer).await;
        }
    });

    let dns_tcp_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = dns_tcp_l.accept().await {
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                while s.read_exact(&mut len_buf).await.is_ok() {
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    let mut buf = vec![0u8; qlen];
                    if s.read_exact(&mut buf).await.is_err() || qlen < 12 {
                        break;
                    }
                    let mut pos = 12;
                    while pos < qlen && buf[pos] != 0 {
                        pos += 1 + buf[pos] as usize;
                    }
                    let qend = (pos + 5).min(qlen);
                    let mut resp = Vec::with_capacity(qend + 16);
                    resp.extend_from_slice(&buf[0..2]);
                    resp.extend_from_slice(&[0x81, 0x80]);
                    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                    resp.extend_from_slice(&buf[12..qend]);
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x58, 0x00, 0x04,
                        127, 0, 0, 1,
                    ]);
                    let rlen = (resp.len() as u16).to_be_bytes();
                    if s.write_all(&rlen).await.is_err() || s.write_all(&resp).await.is_err() {
                        break;
                    }
                    let _ = s.flush().await;
                }
            });
        }
    });

    let _ = tokio::signal::ctrl_c().await;
    plain_task.abort();
    ss_task.abort();
    vmess_task.abort();
    dns_task.abort();
    dns_tcp_task.abort();
}

fn serde_json_line(
    plain: std::net::SocketAddr,
    ss: std::net::SocketAddr,
    vmess: std::net::SocketAddr,
    dns: std::net::SocketAddr,
    dns_tcp: std::net::SocketAddr,
) -> String {
    format!(
        "{{\"plain\":\"{plain}\",\"ss\":\"{ss}\",\"vmess\":\"{vmess}\",\"dns\":\"{dns}\",\"dns_tcp\":\"{dns_tcp}\"}}"
    )
}
