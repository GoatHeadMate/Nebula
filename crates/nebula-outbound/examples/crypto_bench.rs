//! Pure in-memory AEAD benchmark comparing RustCrypto (`aes-gcm` / `chacha20poly1305`)
//! vs `ring::aead` on identical 16 KiB Shadowsocks/VMess-sized frames.
//! Run with: `cargo run --release -p nebula-outbound --example crypto_bench`

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::time::Instant;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce as RcNonce};
use chacha20poly1305::ChaCha20Poly1305;
use nebula_outbound::shadowsocks::{bench_ss_aes256_pair, bench_ss_aes256_wrap};
use nebula_outbound::vmess::{bench_vmess_aes128_pair, bench_vmess_aes128_wrap};
use ring::aead::{self as ring_aead, Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const FRAME_LEN: usize = 16_368;
const TOTAL_MIB: usize = 256;
const ITERS: usize = (TOTAL_MIB * 1024 * 1024) / FRAME_LEN;

fn inc_nonce(n: &mut [u8; 12]) {
    for b in n.iter_mut() {
        let (v, ov) = b.overflowing_add(1);
        *b = v;
        if !ov {
            break;
        }
    }
}

fn bench_rc_aes128() {
    let key = [0x11u8; 16];
    let c = Aes128Gcm::new_from_slice(&key).unwrap();
    let mut buf = vec![0x42u8; FRAME_LEN];
    let mut nonce = [0u8; 12];
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let tag = c
            .encrypt_in_place_detached(RcNonce::from_slice(&nonce), b"", &mut buf)
            .unwrap();
        c.decrypt_in_place_detached(RcNonce::from_slice(&nonce), b"", &mut buf, &tag)
            .unwrap();
        inc_nonce(&mut nonce);
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "rustcrypto_aes128_gcm_rt_mib_s   {:>8.1} ({dt:.3}s)",
        (TOTAL_MIB * 2) as f64 / dt
    );
}

fn bench_ring_aes128() {
    let key = [0x11u8; 16];
    let k = LessSafeKey::new(UnboundKey::new(&ring_aead::AES_128_GCM, &key).unwrap());
    let mut buf = vec![0x42u8; FRAME_LEN];
    let mut nonce = [0u8; 12];
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let tag = k
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut buf,
            )
            .unwrap();
        let mut ct = buf.clone();
        ct.extend_from_slice(tag.as_ref());
        k.open_in_place(
            RingNonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut ct,
        )
        .unwrap();
        inc_nonce(&mut nonce);
    }
    // Fair zero-alloc in-place version (matching RustCrypto's detached tag):
    let mut work = vec![0x42u8; FRAME_LEN + 16];
    let t1 = Instant::now();
    for _ in 0..ITERS {
        let tag = k
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut work[..FRAME_LEN],
            )
            .unwrap();
        work[FRAME_LEN..].copy_from_slice(tag.as_ref());
        k.open_in_place(
            RingNonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut work,
        )
        .unwrap();
        inc_nonce(&mut nonce);
    }
    let dt = t1.elapsed().as_secs_f64();
    let _ = t0;
    println!(
        "ring_aes128_gcm_rt_mib_s         {:>8.1} ({dt:.3}s)",
        (TOTAL_MIB * 2) as f64 / dt
    );
}

fn bench_rc_aes256() {
    let key = [0x22u8; 32];
    let c = Aes256Gcm::new_from_slice(&key).unwrap();
    let mut buf = vec![0x42u8; FRAME_LEN];
    let mut nonce = [0u8; 12];
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let tag = c
            .encrypt_in_place_detached(RcNonce::from_slice(&nonce), b"", &mut buf)
            .unwrap();
        c.decrypt_in_place_detached(RcNonce::from_slice(&nonce), b"", &mut buf, &tag)
            .unwrap();
        inc_nonce(&mut nonce);
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "rustcrypto_aes256_gcm_rt_mib_s   {:>8.1} ({dt:.3}s)",
        (TOTAL_MIB * 2) as f64 / dt
    );
}

fn bench_ring_aes256() {
    let key = [0x22u8; 32];
    let k = LessSafeKey::new(UnboundKey::new(&ring_aead::AES_256_GCM, &key).unwrap());
    let mut work = vec![0x42u8; FRAME_LEN + 16];
    let mut nonce = [0u8; 12];
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let tag = k
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut work[..FRAME_LEN],
            )
            .unwrap();
        work[FRAME_LEN..].copy_from_slice(tag.as_ref());
        k.open_in_place(
            RingNonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut work,
        )
        .unwrap();
        inc_nonce(&mut nonce);
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "ring_aes256_gcm_rt_mib_s         {:>8.1} ({dt:.3}s)",
        (TOTAL_MIB * 2) as f64 / dt
    );
}

fn bench_rc_chacha20() {
    let key = [0x33u8; 32];
    let c = ChaCha20Poly1305::new_from_slice(&key).unwrap();
    let mut buf = vec![0x42u8; FRAME_LEN];
    let mut nonce = [0u8; 12];
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let tag = c
            .encrypt_in_place_detached(RcNonce::from_slice(&nonce), b"", &mut buf)
            .unwrap();
        c.decrypt_in_place_detached(RcNonce::from_slice(&nonce), b"", &mut buf, &tag)
            .unwrap();
        inc_nonce(&mut nonce);
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "rustcrypto_chacha20_rt_mib_s     {:>8.1} ({dt:.3}s)",
        (TOTAL_MIB * 2) as f64 / dt
    );
}

fn bench_ring_chacha20() {
    let key = [0x33u8; 32];
    let k = LessSafeKey::new(UnboundKey::new(&ring_aead::CHACHA20_POLY1305, &key).unwrap());
    let mut work = vec![0x42u8; FRAME_LEN + 16];
    let mut nonce = [0u8; 12];
    let t0 = Instant::now();
    for _ in 0..ITERS {
        let tag = k
            .seal_in_place_separate_tag(
                RingNonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut work[..FRAME_LEN],
            )
            .unwrap();
        work[FRAME_LEN..].copy_from_slice(tag.as_ref());
        k.open_in_place(
            RingNonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut work,
        )
        .unwrap();
        inc_nonce(&mut nonce);
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "ring_chacha20_rt_mib_s           {:>8.1} ({dt:.3}s)",
        (TOTAL_MIB * 2) as f64 / dt
    );
}

fn proc_cpu_seconds() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        // Prefer nanosecond-precision CPU runtime from /proc/self/schedstat.
        if let Ok(s) = std::fs::read_to_string("/proc/self/schedstat")
            && let Some(ns_str) = s.split_whitespace().next()
            && let Ok(ns) = ns_str.parse::<u64>()
        {
            return Some(ns as f64 / 1e9);
        }
        let s = std::fs::read_to_string("/proc/self/stat").ok()?;
        let close = s.rfind(')')?;
        let fields: Vec<&str> = s[close + 2..].split_whitespace().collect();
        let utime: u64 = fields.get(11)?.parse().ok()?;
        let stime: u64 = fields.get(12)?.parse().ok()?;
        Some((utime + stime) as f64 / 100.0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

async fn bench_e2e_stream(
    label: &str,
    total_mib: usize,
    pair: (nebula_core::ProxyStream, nebula_core::ProxyStream),
) {
    let (mut cli, mut srv) = pair;
    let total_bytes = total_mib * 1024 * 1024;
    let chunk = vec![0x5Au8; 64 * 1024];
    let cpu0 = proc_cpu_seconds();
    let t0 = Instant::now();
    let writer = tokio::spawn(async move {
        let mut left = total_bytes;
        while left > 0 {
            let n = left.min(chunk.len());
            cli.write_all(&chunk[..n]).await.unwrap();
            left -= n;
        }
        cli.flush().await.unwrap();
        cli.shutdown().await.unwrap();
    });
    let mut rbuf = vec![0u8; 64 * 1024];
    let mut got = 0usize;
    while let Ok(n) = srv.read(&mut rbuf).await {
        if n == 0 {
            break;
        }
        got += n;
    }
    writer.await.unwrap();
    let dt = t0.elapsed().as_secs_f64();
    assert_eq!(got, total_bytes, "{label}: short read {got}/{total_bytes}");
    let mib_s = total_mib as f64 / dt;
    let cpu_str = match (cpu0, proc_cpu_seconds()) {
        (Some(c0), Some(c1)) => {
            let gib = total_mib as f64 / 1024.0;
            format!(" cpu_s_per_gib={:.3}", (c1 - c0).max(0.0) / gib)
        }
        _ => String::new(),
    };
    println!("{label:<32} {:>8.1} ({dt:.3}s){cpu_str}", mib_s);
}

async fn tcp_pair() -> (nebula_core::ProxyStream, nebula_core::ProxyStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cli, srv) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let cli = cli.unwrap();
    let (srv, _) = srv.unwrap();
    let _ = cli.set_nodelay(true);
    let _ = srv.set_nodelay(true);
    (Box::new(cli), Box::new(srv))
}

fn main() {
    let train_mode = std::env::args().any(|a| a == "--train");
    let stream_mib: usize = std::env::var("CRYPTO_BENCH_MIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if train_mode { 128 } else { 512 });
    if train_mode {
        bench_rc_chacha20();
        bench_ring_chacha20();
    } else {
        bench_rc_aes128();
        bench_ring_aes128();
        bench_rc_aes256();
        bench_ring_aes256();
        bench_rc_chacha20();
        bench_ring_chacha20();
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async move {
        bench_e2e_stream(
            "inmem_ss_aes256_gcm_mib_s",
            stream_mib,
            bench_ss_aes256_pair(256 * 1024),
        )
        .await;
        bench_e2e_stream(
            "inmem_vmess_aes128_gcm_mib_s",
            stream_mib,
            bench_vmess_aes128_pair(256 * 1024),
        )
        .await;
        let (c1, s1) = tcp_pair().await;
        bench_e2e_stream(
            "loopback_ss_aes256_gcm_mib_s",
            stream_mib,
            (
                bench_ss_aes256_wrap(c1, false),
                bench_ss_aes256_wrap(s1, true),
            ),
        )
        .await;
        let (c2, s2) = tcp_pair().await;
        bench_e2e_stream(
            "loopback_vmess_aes128_gcm_mib_s",
            stream_mib,
            (
                bench_vmess_aes128_wrap(c2, false),
                bench_vmess_aes128_wrap(s2, true),
            ),
        )
        .await;
    });
}
