//! Pure-Rust TLS ClientHello parser supporting fragmented TLS records.

use nebula_core::{NebulaError, Result, normalize_domain};

/// Incremental parse outcome used by TCP sniffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseStatus<T> {
    /// Successfully parsed the protocol payload.
    Complete(T),
    /// Matches the protocol prefix, but requires at least this many total bytes.
    NeedMore(usize),
    /// Data does not belong to this protocol.
    NotMatch,
}

/// Extracted metadata from a TLS ClientHello message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsHelloInfo {
    /// Server Name Indication hostname (normalized lowercase), if present.
    pub sni: Option<String>,
    /// Offered ALPN protocol strings.
    pub alpn: Vec<String>,
}

/// Parses a TLS ClientHello across one or more TLS handshake records.
pub fn parse_tls_client_hello(data: &[u8]) -> ParseStatus<TlsHelloInfo> {
    if data.len() < 5 {
        if !data.is_empty() && data[0] != 0x16 {
            return ParseStatus::NotMatch;
        }
        return ParseStatus::NeedMore(5);
    }

    let mut offset = 0usize;
    let mut handshake_buf = Vec::new();
    let mut expected_handshake_len: Option<usize> = None;

    while offset < data.len() {
        if data.len() - offset < 5 {
            return ParseStatus::NeedMore(offset + 5);
        }
        let content_type = data[offset];
        let major = data[offset + 1];
        let minor = data[offset + 2];
        let rec_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;

        if content_type != 0x16 || major != 0x03 || minor > 0x04 || rec_len == 0 || rec_len > 18432
        {
            return ParseStatus::NotMatch;
        }

        let rec_end = offset + 5 + rec_len;
        if data.len() < rec_end {
            return ParseStatus::NeedMore(rec_end);
        }

        // Fast path: single-record complete ClientHello without copying into a Vec.
        if offset == 0 && rec_len >= 4 {
            let rec = &data[5..rec_end];
            if rec[0] != 0x01 {
                return ParseStatus::NotMatch;
            }
            let body_len =
                ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | (rec[3] as usize);
            if body_len > 16384 {
                return ParseStatus::NotMatch;
            }
            if 4 + body_len <= rec.len() {
                return match parse_client_hello_handshake_body(&rec[..4 + body_len]) {
                    Ok(info) => ParseStatus::Complete(info),
                    Err(_) => ParseStatus::NotMatch,
                };
            }
        }

        handshake_buf.extend_from_slice(&data[offset + 5..rec_end]);
        offset = rec_end;

        if expected_handshake_len.is_none() && handshake_buf.len() >= 4 {
            if handshake_buf[0] != 0x01 {
                return ParseStatus::NotMatch;
            }
            let body_len = ((handshake_buf[1] as usize) << 16)
                | ((handshake_buf[2] as usize) << 8)
                | (handshake_buf[3] as usize);
            expected_handshake_len = Some(4 + body_len);
        }

        if let Some(total_len) = expected_handshake_len {
            if handshake_buf.len() >= total_len {
                return match parse_client_hello_handshake_body(&handshake_buf[..total_len]) {
                    Ok(info) => ParseStatus::Complete(info),
                    Err(_) => ParseStatus::NotMatch,
                };
            }
        }
    }

    if let Some(total_len) = expected_handshake_len {
        let missing = total_len.saturating_sub(handshake_buf.len());
        ParseStatus::NeedMore(data.len() + missing + 5)
    } else {
        ParseStatus::NeedMore(data.len() + 5)
    }
}

/// Parses a complete TLS Handshake ClientHello message (`0x01 || u24 len || body`).
///
/// Shared directly with the QUIC Initial CRYPTO stream reassembler.
pub fn parse_client_hello_handshake_body(handshake_msg: &[u8]) -> Result<TlsHelloInfo> {
    if handshake_msg.len() < 4 {
        return Err(NebulaError::Sniff("truncated TLS handshake header".into()));
    }
    if handshake_msg[0] != 0x01 {
        return Err(NebulaError::Sniff(
            "TLS handshake message is not ClientHello".into(),
        ));
    }
    let body_len = ((handshake_msg[1] as usize) << 16)
        | ((handshake_msg[2] as usize) << 8)
        | (handshake_msg[3] as usize);
    if handshake_msg.len() < 4 + body_len {
        return Err(NebulaError::Sniff("incomplete TLS ClientHello body".into()));
    }

    let body = &handshake_msg[4..4 + body_len];
    let mut pos = 0usize;

    // client_version (2) + random (32)
    ensure_len(body, pos, 34)?;
    pos += 34;

    // session_id
    ensure_len(body, pos, 1)?;
    let sid_len = body[pos] as usize;
    pos += 1;
    ensure_len(body, pos, sid_len)?;
    pos += sid_len;

    // cipher_suites
    ensure_len(body, pos, 2)?;
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    ensure_len(body, pos, cs_len)?;
    pos += cs_len;

    // compression_methods
    ensure_len(body, pos, 1)?;
    let cm_len = body[pos] as usize;
    pos += 1;
    ensure_len(body, pos, cm_len)?;
    pos += cm_len;

    let mut info = TlsHelloInfo::default();
    if pos == body.len() {
        return Ok(info);
    }

    // extensions
    ensure_len(body, pos, 2)?;
    let ext_total_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    ensure_len(body, pos, ext_total_len)?;
    let ext_end = pos + ext_total_len;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return Err(NebulaError::Sniff("truncated TLS extension".into()));
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            // server_name (SNI)
            0x0000 => {
                if let Some(sni) = parse_sni_extension(ext_data) {
                    info.sni = Some(sni);
                }
            }
            // application_layer_protocol_negotiation (ALPN)
            0x0010 => {
                info.alpn = parse_alpn_extension(ext_data);
            }
            _ => {}
        }
    }

    Ok(info)
}

fn ensure_len(buf: &[u8], pos: usize, need: usize) -> Result<()> {
    if pos.saturating_add(need) > buf.len() {
        return Err(NebulaError::Sniff("truncated TLS ClientHello field".into()));
    }
    Ok(())
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = (2 + list_len).min(data.len());
    let mut pos = 2usize;

    while pos + 3 <= list_end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > list_end {
            break;
        }
        if name_type == 0x00
            && let Ok(name) = std::str::from_utf8(&data[pos..pos + name_len])
        {
            let norm = normalize_domain(name);
            if !norm.is_empty() {
                return Some(norm);
            }
        }
        pos += name_len;
    }
    None
}

fn parse_alpn_extension(data: &[u8]) -> Vec<String> {
    let mut protos = Vec::new();
    if data.len() < 2 {
        return protos;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = (2 + list_len).min(data.len());
    let mut pos = 2usize;

    while pos < list_end {
        let len = data[pos] as usize;
        pos += 1;
        if pos + len > list_end {
            break;
        }
        if let Ok(proto) = std::str::from_utf8(&data[pos..pos + len]) {
            protos.push(proto.to_string());
        }
        pos += len;
    }
    protos
}
