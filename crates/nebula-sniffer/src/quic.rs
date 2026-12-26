//! Pure-Rust RFC 9000/9001/9369 QUIC v1 and v2 Initial packet decryption and SNI sniffer.

use std::collections::BTreeMap;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hkdf::Hkdf;
use nebula_core::{NebulaError, Result};
use sha2::Sha256;

use crate::tls::{TlsHelloInfo, parse_client_hello_handshake_body};

/// QUIC version 1 (RFC 9000).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;
/// QUIC version 2 (RFC 9369).
pub const QUIC_VERSION_2: u32 = 0x6b33_43cf;

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Derived Initial packet protection keys.
pub(crate) struct InitialKeys {
    pub(crate) key: [u8; 16],
    pub(crate) iv: [u8; 12],
    pub(crate) hp: [u8; 16],
}

/// Attempts to decrypt a QUIC v1 or v2 Initial packet and extract TLS ClientHello SNI/ALPN.
///
/// Returns `Ok(None)` if the packet is not a QUIC Initial packet or does not yet contain a
/// complete ClientHello starting at CRYPTO offset 0.
pub fn parse_quic_initial_sni(packet: &[u8]) -> Result<Option<TlsHelloInfo>> {
    if packet.len() < 7 {
        return Ok(None);
    }

    let first = packet[0];
    // Long header (0x80) and fixed bit (0x40).
    if (first & 0xC0) != 0xC0 {
        return Ok(None);
    }

    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let packet_type = (first >> 4) & 0x03;
    let is_initial = match version {
        QUIC_VERSION_1 => packet_type == 0x00,
        QUIC_VERSION_2 => packet_type == 0x01,
        _ => return Ok(None),
    };
    if !is_initial {
        return Ok(None);
    }

    let mut pos = 5usize;
    if pos >= packet.len() {
        return Ok(None);
    }
    let dcid_len = packet[pos] as usize;
    pos += 1;
    if pos + dcid_len > packet.len() {
        return Err(NebulaError::Sniff("truncated QUIC DCID".into()));
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;

    if pos >= packet.len() {
        return Err(NebulaError::Sniff("missing QUIC SCID length".into()));
    }
    let scid_len = packet[pos] as usize;
    pos += 1;
    if pos + scid_len > packet.len() {
        return Err(NebulaError::Sniff("truncated QUIC SCID".into()));
    }
    pos += scid_len;

    // Token length + token
    let (token_len, consumed) = decode_varint(&packet[pos..])?;
    pos += consumed;
    let token_len = usize::try_from(token_len)
        .map_err(|_| NebulaError::Sniff("QUIC token length overflow".into()))?;
    pos = pos
        .checked_add(token_len)
        .filter(|&e| e <= packet.len())
        .ok_or_else(|| NebulaError::Sniff("truncated QUIC token".into()))?;

    // Payload length (includes packet number + ciphertext + 16-byte GCM tag)
    let (payload_len, consumed) = decode_varint(&packet[pos..])?;
    pos += consumed;
    let payload_len = usize::try_from(payload_len)
        .map_err(|_| NebulaError::Sniff("QUIC length overflow".into()))?;
    let pn_offset = pos;
    let pkt_end = pn_offset
        .checked_add(payload_len)
        .filter(|&e| e <= packet.len() && payload_len >= 20)
        .ok_or_else(|| NebulaError::Sniff("truncated QUIC Initial payload".into()))?;

    let sample_offset = pn_offset
        .checked_add(4)
        .ok_or_else(|| NebulaError::Sniff("QUIC HP sample offset overflow".into()))?;
    let sample_end = sample_offset
        .checked_add(16)
        .filter(|&e| e <= packet.len())
        .ok_or_else(|| NebulaError::Sniff("truncated QUIC HP sample".into()))?;

    let keys = derive_client_initial_keys(version, dcid)?;
    let mask = header_protection_mask(&keys.hp, &packet[sample_offset..sample_end]);

    let unmasked_first = first ^ (mask[0] & 0x0F);
    let pn_len = ((unmasked_first & 0x03) + 1) as usize;
    if pn_offset.checked_add(pn_len + 16).is_none_or(|e| e > pkt_end) {
        return Err(NebulaError::Sniff(
            "invalid QUIC packet number length".into(),
        ));
    }

    let mut header = packet[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut pn = 0u64;
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | u64::from(b);
    }

    let nonce_bytes = build_nonce(&keys.iv, pn);
    let ciphertext = &packet[pn_offset + pn_len..pn_offset + payload_len];
    let cipher = Aes128Gcm::new_from_slice(&keys.key)
        .map_err(|_| NebulaError::Sniff("invalid AES-128-GCM key length".into()))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: &header,
            },
        )
        .map_err(|_| NebulaError::Sniff("QUIC Initial AEAD decryption failed".into()))?;

    let crypto_stream = extract_crypto_stream(&plaintext)?;
    if crypto_stream.is_empty() {
        return Ok(None);
    }

    match parse_client_hello_handshake_body(&crypto_stream) {
        Ok(info) => Ok(Some(info)),
        Err(_) => Ok(None),
    }
}

pub(crate) fn derive_client_initial_keys(version: u32, dcid: &[u8]) -> Result<InitialKeys> {
    let (salt, key_label, iv_label, hp_label) = match version {
        QUIC_VERSION_1 => (
            &QUIC_V1_INITIAL_SALT,
            b"quic key".as_slice(),
            b"quic iv".as_slice(),
            b"quic hp".as_slice(),
        ),
        QUIC_VERSION_2 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key".as_slice(),
            b"quicv2 iv".as_slice(),
            b"quicv2 hp".as_slice(),
        ),
        _ => {
            return Err(NebulaError::Sniff(format!(
                "unsupported QUIC version: {version:#x}"
            )));
        }
    };

    let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let initial_hkdf = Hkdf::<Sha256>::from_prk(&initial_secret)
        .map_err(|_| NebulaError::Sniff("HKDF initial secret error".into()))?;

    let mut client_initial_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_initial_secret)?;

    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_initial_secret)
        .map_err(|_| NebulaError::Sniff("HKDF client secret error".into()))?;

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_hkdf, key_label, &mut key)?;
    hkdf_expand_label(&client_hkdf, iv_label, &mut iv)?;
    hkdf_expand_label(&client_hkdf, hp_label, &mut hp)?;

    Ok(InitialKeys { key, iv, hp })
}

fn hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Result<()> {
    let full_label_len = 6 + label.len();
    let total = 2 + 1 + full_label_len + 1;
    let mut info = [0u8; 32];
    if total > info.len() {
        return Err(NebulaError::Sniff("HKDF label too long".into()));
    }
    info[0..2].copy_from_slice(&(out.len() as u16).to_be_bytes());
    info[2] = full_label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0u8; // empty context

    hkdf.expand(&info[..total], out)
        .map_err(|_| NebulaError::Sniff("HKDF-Expand-Label failed".into()))
}

pub(crate) fn header_protection_mask(hp_key: &[u8; 16], sample: &[u8]) -> [u8; 5] {
    let cipher = Aes128::new(GenericArray::from_slice(hp_key));
    let mut block = GenericArray::clone_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut block);
    let mut mask = [0u8; 5];
    mask.copy_from_slice(&block[..5]);
    mask
}

pub(crate) fn build_nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }
    nonce
}

fn extract_crypto_stream(frames: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut fragments: BTreeMap<usize, &[u8]> = BTreeMap::new();

    while pos < frames.len() {
        let (frame_type, consumed) = decode_varint(&frames[pos..])?;
        pos += consumed;
        match frame_type {
            // PADDING / PING
            0x00 | 0x01 => {}
            // ACK / ACK_ECN — skip according to RFC 9000 Section 19.3
            0x02 | 0x03 => {
                // largest_acked, ack_delay, ack_range_count, first_ack_range
                let (_, c1) = decode_varint(&frames[pos..])?;
                pos += c1;
                let (_, c2) = decode_varint(&frames[pos..])?;
                pos += c2;
                let (range_count, c3) = decode_varint(&frames[pos..])?;
                pos += c3;
                let (_, c4) = decode_varint(&frames[pos..])?;
                pos += c4;
                for _ in 0..range_count {
                    let (_, cg) = decode_varint(&frames[pos..])?;
                    pos += cg;
                    let (_, cl) = decode_varint(&frames[pos..])?;
                    pos += cl;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_, ce) = decode_varint(&frames[pos..])?;
                        pos += ce;
                    }
                }
            }
            // CRYPTO
            0x06 => {
                let (offset, c1) = decode_varint(&frames[pos..])?;
                pos += c1;
                let (len, c2) = decode_varint(&frames[pos..])?;
                pos += c2;
                let offset = usize::try_from(offset)
                    .map_err(|_| NebulaError::Sniff("CRYPTO offset overflow".into()))?;
                let len = usize::try_from(len)
                    .map_err(|_| NebulaError::Sniff("CRYPTO length overflow".into()))?;
                let end = pos
                    .checked_add(len)
                    .filter(|&e| e <= frames.len())
                    .ok_or_else(|| NebulaError::Sniff("truncated QUIC CRYPTO frame".into()))?;
                fragments.insert(offset, &frames[pos..end]);
                pos = end;
            }
            // Other unexpected frames stop scanning cleanly
            _ => break,
        }
    }

    // Reassemble contiguous bytes starting from offset 0
    let mut assembled = Vec::new();
    for (offset, data) in fragments {
        if offset > assembled.len() {
            break;
        }
        let Some(end) = offset.checked_add(data.len()) else {
            break;
        };
        if end > assembled.len() {
            let skip = assembled.len() - offset;
            assembled.extend_from_slice(&data[skip..]);
        }
    }
    Ok(assembled)
}

pub(crate) fn decode_varint(data: &[u8]) -> Result<(u64, usize)> {
    if data.is_empty() {
        return Err(NebulaError::Sniff("unexpected EOF in QUIC varint".into()));
    }
    let first = data[0];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if data.len() < len {
        return Err(NebulaError::Sniff("truncated QUIC varint".into()));
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &data[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

#[cfg(test)]
pub(crate) fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}
