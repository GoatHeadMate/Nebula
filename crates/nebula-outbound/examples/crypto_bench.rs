//! Pure in-memory AEAD benchmark comparing RustCrypto (`aes-gcm` / `chacha20poly1305`)
//! vs `ring::aead` on identical 16 KiB Shadowsocks/VMess-sized frames.
//! Run with: `cargo run --release -p nebula-outbound --example crypto_bench`

use std::time::Instant;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce as RcNonce};
use chacha20poly1305::ChaCha20Poly1305;
use ring::aead::{self as ring_aead, Aad, LessSafeKey, Nonce as RingNonce, UnboundKey};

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

fn main() {
    bench_rc_aes128();
    bench_ring_aes128();
    bench_rc_aes256();
    bench_ring_aes256();
    bench_rc_chacha20();
    bench_ring_chacha20();
}
