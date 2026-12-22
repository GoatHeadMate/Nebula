//! Repeatable in-memory encrypted outbound throughput benchmark (SS AES-256-GCM & VMess AES-128-GCM).
//! Run with: `cargo run --release -p nebula-outbound --example crypto_bench`

use std::sync::Arc;
use std::time::Instant;

use aes::Aes128;
use aes::cipher::{BlockDecrypt, generic_array::GenericArray};
use aes_gcm::aead::{Aead, AeadInPlace, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use async_trait::async_trait;
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use nebula_config::{TlsConfig, TransportConfig};
use nebula_core::{Network, Outbound, ProxyStream, Result, SessionMetadata, TargetAddr};
use nebula_outbound::{ShadowsocksOutbound, VmessOutbound, evp_bytes_to_key, vmess_kdf};
use nebula_transport::{Dialer, DirectDialer};
use sha1::Sha1;
use sha2::Sha256;
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, XofReader};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

struct OneShotDialer(Mutex<Option<DuplexStream>>);

#[async_trait]
impl Dialer for OneShotDialer {
    async fn dial_tcp(&self, _dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        Ok(Box::new(
            self.0.lock().await.take().expect("one-shot stream"),
        ))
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

fn ss_subkey(master_key: &[u8], salt: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    let mut out = [0u8; 32];
    hk.expand(b"ss-subkey", &mut out).unwrap();
    out
}

async fn bench_ss_aes256gcm(total_bytes: usize) -> f64 {
    let password = "bench-ss-password";
    let master_key = evp_bytes_to_key(password.as_bytes(), 32);
    let (client_io, mut server_io) = duplex(256 * 1024);

    let srv = tokio::spawn(async move {
        let mut req_salt = [0u8; 32];
        server_io.read_exact(&mut req_salt).await.unwrap();
        let subkey = ss_subkey(&master_key, &req_salt);
        let aead = Aes256Gcm::new_from_slice(&subkey).unwrap();
        let mut nonce = [0u8; 12];

        // Read header length + address
        let mut ct_len = [0u8; 18];
        server_io.read_exact(&mut ct_len).await.unwrap();
        let lb = aead
            .decrypt(Nonce::from_slice(&nonce), ct_len.as_ref())
            .unwrap();
        inc_nonce_le(&mut nonce);
        let alen = u16::from_be_bytes([lb[0], lb[1]]) as usize;
        let mut ct_addr = vec![0u8; alen + 16];
        server_io.read_exact(&mut ct_addr).await.unwrap();
        let _ = aead
            .decrypt(Nonce::from_slice(&nonce), ct_addr.as_slice())
            .unwrap();
        inc_nonce_le(&mut nonce);

        // Drain data chunks
        let mut buf = vec![0u8; 32 * 1024];
        let mut received = 0usize;
        while server_io.read_exact(&mut ct_len).await.is_ok() {
            let lb = aead
                .decrypt(Nonce::from_slice(&nonce), ct_len.as_ref())
                .unwrap();
            inc_nonce_le(&mut nonce);
            let clen = (u16::from_be_bytes([lb[0], lb[1]]) as usize) & 0x3FFF;
            buf.resize(clen + 16, 0);
            server_io.read_exact(&mut buf).await.unwrap();
            let plain = aead
                .decrypt(Nonce::from_slice(&nonce), buf.as_slice())
                .unwrap();
            inc_nonce_le(&mut nonce);
            received += plain.len();
        }
        received
    });

    let dst = TargetAddr::from_domain("bench.example", 443);
    let meta = SessionMetadata::new(
        "t",
        "t",
        Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        dst.clone(),
    );
    let ob = ShadowsocksOutbound::new(
        "ss",
        dst.clone(),
        "aes-256-gcm",
        password,
        false,
        Arc::new(OneShotDialer(Mutex::new(Some(client_io)))),
    )
    .unwrap();

    let chunk = vec![0x33u8; 16 * 1024];
    let t0 = Instant::now();
    let mut stream = ob.dial_tcp(&dst, &meta).await.unwrap();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        stream.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    stream.shutdown().await.unwrap();
    drop(stream);
    let rx = srv.await.unwrap();
    assert_eq!(rx, total_bytes);
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

fn vmess_cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid.as_bytes());
    h.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    h.finalize().into()
}

struct ShakeMask(sha3::Shake128Reader);
impl ShakeMask {
    fn new(iv: &[u8; 16]) -> Self {
        use sha3::digest::Update;
        let mut h = Shake128::default();
        Update::update(&mut h, iv);
        Self(h.finalize_xof())
    }
    fn next_mask(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.0.read(&mut b);
        u16::from_be_bytes(b)
    }
}

fn vmess_body_nonce(base_iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..2].copy_from_slice(&count.to_be_bytes());
    n[2..12].copy_from_slice(&base_iv[2..12]);
    n
}

async fn bench_vmess_aes128gcm(total_bytes: usize) -> f64 {
    let uuid_str = "11111111-2222-3333-4444-555555555555";
    let uuid = Uuid::parse_str(uuid_str).unwrap();
    let cmd_key = vmess_cmd_key(&uuid);
    let (client_io, mut server_io) = duplex(256 * 1024);

    let srv = tokio::spawn(async move {
        let mut auth_id = [0u8; 16];
        server_io.read_exact(&mut auth_id).await.unwrap();
        let auth_key = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
        let mut dec_auth = auth_id;
        Aes128::new(GenericArray::from_slice(&auth_key[..16]))
            .decrypt_block(GenericArray::from_mut_slice(&mut dec_auth));

        let mut hdr_len_ct = [0u8; 18];
        server_io.read_exact(&mut hdr_len_ct).await.unwrap();
        let mut conn_nonce = [0u8; 8];
        server_io.read_exact(&mut conn_nonce).await.unwrap();

        let len_key = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
        );
        let len_nonce = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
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
        let mut hdr_ct = vec![0u8; hdr_len + 16];
        server_io.read_exact(&mut hdr_ct).await.unwrap();
        let hdr_key = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
        let hdr_nonce = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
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
        let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
        let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
        let resp_v = hdr[33];

        // Response header
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let rlen_key = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len Key"]);
        let rlen_iv = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len IV"]);
        let enc_len = Aes128Gcm::new_from_slice(&rlen_key[..16])
            .unwrap()
            .encrypt(Nonce::from_slice(&rlen_iv[..12]), &4u16.to_be_bytes()[..])
            .unwrap();
        let rh_key = vmess_kdf(&resp_key, &[b"AEAD Resp Header Key"]);
        let rh_iv = vmess_kdf(&resp_key, &[b"AEAD Resp Header IV"]);
        let enc_rh = Aes128Gcm::new_from_slice(&rh_key[..16])
            .unwrap()
            .encrypt(Nonce::from_slice(&rh_iv[..12]), &[resp_v, 0, 0, 0][..])
            .unwrap();
        server_io.write_all(&enc_len).await.unwrap();
        server_io.write_all(&enc_rh).await.unwrap();
        server_io.flush().await.unwrap();

        let aead = Aes128Gcm::new_from_slice(&req_key).unwrap();
        let mut r_mask = ShakeMask::new(&req_iv);
        let mut r_count = 0u16;
        let mut lb = [0u8; 2];
        let mut buf = vec![0u8; 32 * 1024];
        let mut received = 0usize;
        while server_io.read_exact(&mut lb).await.is_ok() {
            let wire_len = (u16::from_be_bytes(lb) ^ r_mask.next_mask()) as usize;
            if wire_len == 16 {
                let mut tag = [0u8; 16];
                server_io.read_exact(&mut tag).await.unwrap();
                break;
            }
            buf.resize(wire_len, 0);
            server_io.read_exact(&mut buf).await.unwrap();
            let nonce = vmess_body_nonce(&req_iv, r_count);
            r_count = r_count.wrapping_add(1);
            let plain = aead
                .decrypt(Nonce::from_slice(&nonce), buf.as_slice())
                .unwrap();
            received += plain.len();
        }
        received
    });

    let dst = TargetAddr::from_domain("bench.example", 443);
    let meta = SessionMetadata::new(
        "t",
        "t",
        Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        dst.clone(),
    );
    let ob = VmessOutbound::new(
        "vmess",
        dst.clone(),
        uuid_str,
        "aes-128-gcm",
        TlsConfig::default(),
        TransportConfig::Tcp,
        false,
        Arc::new(OneShotDialer(Mutex::new(Some(client_io)))),
    )
    .unwrap();

    let chunk = vec![0x33u8; 16 * 1024];
    let t0 = Instant::now();
    let mut stream = ob.dial_tcp(&dst, &meta).await.unwrap();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        stream.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    stream.shutdown().await.unwrap();
    drop(stream);
    let rx = srv.await.unwrap();
    assert_eq!(rx, total_bytes);
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

async fn bench_raw_duplex(total_bytes: usize) -> f64 {
    let (mut c, mut s) = duplex(256 * 1024);
    let srv = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        let mut got = 0usize;
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
            got += n;
        }
        got
    });
    let chunk = vec![0x33u8; 16 * 1024];
    let t0 = Instant::now();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        c.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    c.shutdown().await.unwrap();
    drop(c);
    assert_eq!(srv.await.unwrap(), total_bytes);
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

fn bench_raw_aes256gcm(total_bytes: usize) -> f64 {
    let key = [0x42u8; 32];
    let aead = Aes256Gcm::new_from_slice(&key).unwrap();
    let mut nonce = [0u8; 12];
    let mut buf = vec![0x33u8; 16 * 1024];
    let chunks = total_bytes / buf.len();
    let t0 = Instant::now();
    for _ in 0..chunks {
        let n = Nonce::from_slice(&nonce);
        let tag = aead.encrypt_in_place_detached(n, b"", &mut buf).unwrap();
        aead.decrypt_in_place_detached(n, b"", &mut buf, &tag)
            .unwrap();
        inc_nonce_le(&mut nonce);
    }
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

fn bench_raw_aes128gcm(total_bytes: usize) -> f64 {
    let key = [0x42u8; 16];
    let aead = Aes128Gcm::new_from_slice(&key).unwrap();
    let mut nonce = [0u8; 12];
    let mut buf = vec![0x33u8; 16 * 1024];
    let chunks = total_bytes / buf.len();
    let t0 = Instant::now();
    for _ in 0..chunks {
        let n = Nonce::from_slice(&nonce);
        let tag = aead.encrypt_in_place_detached(n, b"", &mut buf).unwrap();
        aead.decrypt_in_place_detached(n, b"", &mut buf, &tag)
            .unwrap();
        inc_nonce_le(&mut nonce);
    }
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

async fn bench_ss_aes256gcm_tcp(total_bytes: usize) -> f64 {
    let password = "bench-ss-password";
    let master_key = evp_bytes_to_key(password.as_bytes(), 32);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut server_io, _) = listener.accept().await.unwrap();
        let _ = server_io.set_nodelay(true);
        let mut req_salt = [0u8; 32];
        server_io.read_exact(&mut req_salt).await.unwrap();
        let subkey = ss_subkey(&master_key, &req_salt);
        let aead = Aes256Gcm::new_from_slice(&subkey).unwrap();
        let mut nonce = [0u8; 12];

        let mut ct_len = [0u8; 18];
        server_io.read_exact(&mut ct_len).await.unwrap();
        let lb = aead
            .decrypt(Nonce::from_slice(&nonce), ct_len.as_ref())
            .unwrap();
        inc_nonce_le(&mut nonce);
        let alen = u16::from_be_bytes([lb[0], lb[1]]) as usize;
        let mut ct_addr = vec![0u8; alen + 16];
        server_io.read_exact(&mut ct_addr).await.unwrap();
        let _ = aead
            .decrypt(Nonce::from_slice(&nonce), ct_addr.as_slice())
            .unwrap();
        inc_nonce_le(&mut nonce);

        let mut buf = vec![0u8; 32 * 1024];
        let mut received = 0usize;
        while server_io.read_exact(&mut ct_len).await.is_ok() {
            let lb = aead
                .decrypt(Nonce::from_slice(&nonce), ct_len.as_ref())
                .unwrap();
            inc_nonce_le(&mut nonce);
            let clen = (u16::from_be_bytes([lb[0], lb[1]]) as usize) & 0x3FFF;
            buf.resize(clen + 16, 0);
            server_io.read_exact(&mut buf).await.unwrap();
            let plain = aead
                .decrypt(Nonce::from_slice(&nonce), buf.as_slice())
                .unwrap();
            inc_nonce_le(&mut nonce);
            received += plain.len();
        }
        received
    });

    let srv_addr = TargetAddr::from_socket_addr(addr);
    let dst = TargetAddr::from_domain("bench.example", 443);
    let meta = SessionMetadata::new(
        "t",
        "t",
        Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        dst.clone(),
    );
    let ob = ShadowsocksOutbound::new(
        "ss",
        srv_addr,
        "aes-256-gcm",
        password,
        false,
        Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            std::time::Duration::from_secs(5),
        )),
    )
    .unwrap();

    let chunk = vec![0x33u8; 16 * 1024];
    let t0 = Instant::now();
    let mut stream = ob.dial_tcp(&dst, &meta).await.unwrap();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        stream.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    stream.shutdown().await.unwrap();
    drop(stream);
    let rx = srv.await.unwrap();
    assert_eq!(rx, total_bytes);
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

async fn bench_vmess_aes128gcm_tcp(total_bytes: usize) -> f64 {
    let uuid_str = "11111111-2222-3333-4444-555555555555";
    let uuid = Uuid::parse_str(uuid_str).unwrap();
    let cmd_key = vmess_cmd_key(&uuid);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut server_io, _) = listener.accept().await.unwrap();
        let _ = server_io.set_nodelay(true);
        let mut auth_id = [0u8; 16];
        server_io.read_exact(&mut auth_id).await.unwrap();
        let auth_key = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
        let mut dec_auth = auth_id;
        Aes128::new(GenericArray::from_slice(&auth_key[..16]))
            .decrypt_block(GenericArray::from_mut_slice(&mut dec_auth));

        let mut hdr_len_ct = [0u8; 18];
        server_io.read_exact(&mut hdr_len_ct).await.unwrap();
        let mut conn_nonce = [0u8; 8];
        server_io.read_exact(&mut conn_nonce).await.unwrap();

        let len_key = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce],
        );
        let len_nonce = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce],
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
        let mut hdr_ct = vec![0u8; hdr_len + 16];
        server_io.read_exact(&mut hdr_ct).await.unwrap();
        let hdr_key = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
        let hdr_nonce = vmess_kdf(
            &cmd_key,
            &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce],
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
        let req_iv: [u8; 16] = hdr[1..17].try_into().unwrap();
        let req_key: [u8; 16] = hdr[17..33].try_into().unwrap();
        let resp_v = hdr[33];

        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
        let rlen_key = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len Key"]);
        let rlen_iv = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len IV"]);
        let enc_len = Aes128Gcm::new_from_slice(&rlen_key[..16])
            .unwrap()
            .encrypt(Nonce::from_slice(&rlen_iv[..12]), &4u16.to_be_bytes()[..])
            .unwrap();
        let rh_key = vmess_kdf(&resp_key, &[b"AEAD Resp Header Key"]);
        let rh_iv = vmess_kdf(&resp_key, &[b"AEAD Resp Header IV"]);
        let enc_rh = Aes128Gcm::new_from_slice(&rh_key[..16])
            .unwrap()
            .encrypt(Nonce::from_slice(&rh_iv[..12]), &[resp_v, 0, 0, 0][..])
            .unwrap();
        server_io.write_all(&enc_len).await.unwrap();
        server_io.write_all(&enc_rh).await.unwrap();
        server_io.flush().await.unwrap();

        let aead = Aes128Gcm::new_from_slice(&req_key).unwrap();
        let mut r_mask = ShakeMask::new(&req_iv);
        let mut r_count = 0u16;
        let mut lb = [0u8; 2];
        let mut buf = vec![0u8; 32 * 1024];
        let mut received = 0usize;
        while server_io.read_exact(&mut lb).await.is_ok() {
            let wire_len = (u16::from_be_bytes(lb) ^ r_mask.next_mask()) as usize;
            if wire_len == 16 {
                let mut tag = [0u8; 16];
                server_io.read_exact(&mut tag).await.unwrap();
                break;
            }
            buf.resize(wire_len, 0);
            server_io.read_exact(&mut buf).await.unwrap();
            let nonce = vmess_body_nonce(&req_iv, r_count);
            r_count = r_count.wrapping_add(1);
            let plain = aead
                .decrypt(Nonce::from_slice(&nonce), buf.as_slice())
                .unwrap();
            received += plain.len();
        }
        received
    });

    let srv_addr = TargetAddr::from_socket_addr(addr);
    let dst = TargetAddr::from_domain("bench.example", 443);
    let meta = SessionMetadata::new(
        "t",
        "t",
        Network::Tcp,
        "127.0.0.1:40000".parse().unwrap(),
        dst.clone(),
    );
    let ob = VmessOutbound::new(
        "vmess",
        srv_addr,
        uuid_str,
        "aes-128-gcm",
        TlsConfig::default(),
        TransportConfig::Tcp,
        false,
        Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            std::time::Duration::from_secs(5),
        )),
    )
    .unwrap();

    let chunk = vec![0x33u8; 16 * 1024];
    let t0 = Instant::now();
    let mut stream = ob.dial_tcp(&dst, &meta).await.unwrap();
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        stream.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    stream.shutdown().await.unwrap();
    let rx = srv.await.unwrap();
    drop(stream);
    assert_eq!(rx, total_bytes);
    (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64()
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let total = 32 * 1024 * 1024;
    let raw_dup = bench_raw_duplex(total).await;
    println!("raw_duplex_32m_mib_s         {raw_dup:.1}");
    let raw_256 = bench_raw_aes256gcm(total);
    println!("raw_aes256gcm_16k_mib_s      {raw_256:.1}");
    let raw_128 = bench_raw_aes128gcm(total);
    println!("raw_aes128gcm_16k_mib_s      {raw_128:.1}");
    let ss_mib = bench_ss_aes256gcm(total).await;
    println!("ss_aes256gcm_mib_s           {ss_mib:.1}");
    let vm_mib = bench_vmess_aes128gcm(total).await;
    println!("vmess_aes128gcm_mib_s        {vm_mib:.1}");
    let ss_tcp = bench_ss_aes256gcm_tcp(total).await;
    println!("ss_aes256gcm_tcp_mib_s       {ss_tcp:.1}");
    let vm_tcp = bench_vmess_aes128gcm_tcp(total).await;
    println!("vmess_aes128gcm_tcp_mib_s    {vm_tcp:.1}");
}
