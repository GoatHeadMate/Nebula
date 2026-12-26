//! Zero-loss TLS, HTTP/1.x, and QUIC v1/v2 Initial packet sniffer for Nebula.

#![forbid(unsafe_code)]

pub mod http;
pub mod peek;
pub mod quic;
pub mod tls;

use std::time::Duration;

use nebula_config::SnifferConfig;
use nebula_core::{Result, SessionMetadata, SniffProtocol, SniffResult, normalize_domain_cow};
use tokio::io::{AsyncRead, AsyncWrite};

pub use http::parse_http_host;
pub use peek::PeekStream;
pub use quic::{QUIC_VERSION_1, QUIC_VERSION_2, parse_quic_initial_sni};
pub use tls::{
    ParseStatus, TlsHelloInfo, parse_client_hello_handshake_body, parse_tls_client_hello,
};

/// Configured protocol sniffer respecting port/domain bypass rules and timeouts.
#[derive(Debug, Clone)]
pub struct Sniffer {
    config: SnifferConfig,
    force_patterns: Vec<String>,
    skip_patterns: Vec<String>,
}

impl Sniffer {
    /// Creates a new sniffer from [`SnifferConfig`].
    pub fn new(config: SnifferConfig) -> Self {
        let force_patterns = config
            .force_domains
            .iter()
            .map(|s| nebula_core::normalize_domain(s))
            .collect();
        let skip_patterns = config
            .skip_domains
            .iter()
            .map(|s| nebula_core::normalize_domain(s))
            .collect();
        Self {
            config,
            force_patterns,
            skip_patterns,
        }
    }

    /// Returns a reference to the active sniffer config.
    pub fn config(&self) -> &SnifferConfig {
        &self.config
    }

    /// Non-destructively sniffs the beginning of a TCP stream.
    ///
    /// Always returns a [`PeekStream`] containing every byte read from `stream` so downstream
    /// proxying sees the exact untouched wire stream.
    pub async fn sniff_tcp<S>(
        &self,
        stream: S,
        meta: &SessionMetadata,
    ) -> Result<(PeekStream<S>, Option<SniffResult>)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut peek = PeekStream::new(stream);
        if !self.should_sniff(meta) {
            return Ok((peek, None));
        }

        let want_tls = self.config.protocols.contains(&SniffProtocol::Tls);
        let want_http = self.config.protocols.contains(&SniffProtocol::Http);
        if !want_tls && !want_http {
            return Ok((peek, None));
        }

        let wait = Duration::from_millis(self.config.timeout_ms.max(50));
        let max_peek = 4096usize;
        let deadline = tokio::time::Instant::now() + wait;

        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            let n = match peek.peek_more(max_peek, remaining).await {
                Ok(n) => n,
                Err(_) => break,
            };
            let data = peek.buffered();
            if data.is_empty() {
                break;
            }

            if want_tls {
                match parse_tls_client_hello(data) {
                    ParseStatus::Complete(info) => {
                        return Ok((
                            peek,
                            Some(SniffResult {
                                protocol: SniffProtocol::Tls,
                                host: info.sni,
                                alpn: info.alpn.into_iter().next(),
                            }),
                        ));
                    }
                    ParseStatus::NeedMore(_) if n > 0 && data.len() < max_peek => continue,
                    _ => {}
                }
            }

            if want_http {
                match parse_http_host(data) {
                    ParseStatus::Complete(host) => {
                        return Ok((
                            peek,
                            Some(SniffResult {
                                protocol: SniffProtocol::Http,
                                host: Some(host),
                                alpn: None,
                            }),
                        ));
                    }
                    ParseStatus::NeedMore(_) if n > 0 && data.len() < max_peek => continue,
                    _ => {}
                }
            }

            break;
        }

        Ok((peek, None))
    }

    /// Sniffs the first UDP datagram payload (e.g., QUIC v1/v2 Initial packet).
    pub fn sniff_udp(&self, payload: &[u8], meta: &SessionMetadata) -> Option<SniffResult> {
        if !self.should_sniff(meta) {
            return None;
        }
        if !self.config.protocols.contains(&SniffProtocol::Quic) {
            return None;
        }
        let info = parse_quic_initial_sni(payload).ok().flatten()?;
        Some(SniffResult {
            protocol: SniffProtocol::Quic,
            host: info.sni,
            alpn: info.alpn.into_iter().next(),
        })
    }

    /// Returns `true` if sniffing is enabled and applicable for `meta`.
    pub fn should_sniff(&self, meta: &SessionMetadata) -> bool {
        if !self.config.enabled {
            return false;
        }
        if self.config.skip_ports.contains(&meta.dst.port) {
            return false;
        }
        if !self.config.parse_pure_ip && meta.dst.as_ip().is_some() && meta.fake_ip_domain.is_none()
        {
            return false;
        }
        if let Some(domain) = meta.effective_domain() {
            let norm = normalize_domain_cow(domain);
            if matches_any_pattern(&norm, &self.force_patterns) {
                return true;
            }
            if matches_any_pattern(&norm, &self.skip_patterns) {
                return false;
            }
        }
        true
    }

    /// Returns `true` when sniffing can still influence routing or destination override.
    ///
    /// Skips peeking when a real domain is already known and neither the router nor
    /// `override_destination`/`force_domains` needs sniffed metadata.
    pub fn should_sniff_for(&self, meta: &SessionMetadata, router_needs_sniff: bool) -> bool {
        if !self.should_sniff(meta) {
            return false;
        }
        if let Some(dom) = meta.dst.as_domain()
            && meta.fake_ip_domain.is_none()
            && !router_needs_sniff
            && !self.config.override_destination
        {
            let norm = normalize_domain_cow(dom);
            if !matches_any_pattern(&norm, &self.force_patterns) {
                return false;
            }
        }
        true
    }
}

fn matches_any_pattern(domain: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| {
        if let Some(suffix) = pat.strip_prefix("*.") {
            domain == suffix
                || domain
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        } else if let Some(suffix) = pat.strip_prefix('.') {
            domain == suffix
                || domain
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        } else {
            domain == pat
        }
    })
}

#[cfg(test)]
mod tests {
    use aes_gcm::aead::{Aead, Payload};
    use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
    use nebula_core::{Network, TargetAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn build_client_hello_handshake(sni: &str, alpn: &[&str]) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI extension
        let sni_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        // ALPN extension
        if !alpn.is_empty() {
            let mut alpn_list = Vec::new();
            for proto in alpn {
                alpn_list.push(proto.len() as u8);
                alpn_list.extend_from_slice(proto.as_bytes());
            }
            let mut alpn_ext = Vec::new();
            alpn_ext.extend_from_slice(&(alpn_list.len() as u16).to_be_bytes());
            alpn_ext.extend_from_slice(&alpn_list);
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&alpn_ext);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods len
        body.push(0); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xFF) as u8);
        hs.push(((len >> 8) & 0xFF) as u8);
        hs.push((len & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_records(handshake: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in handshake.chunks(chunk_size) {
            out.push(0x16);
            out.extend_from_slice(&[0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn build_encrypted_quic_initial(
        version: u32,
        dcid: &[u8],
        pn: u32,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let keys = quic::derive_client_initial_keys(version, dcid).expect("derive keys");
        let pn_bytes = pn.to_be_bytes(); // 4-byte PN
        let packet_type = if version == QUIC_VERSION_1 {
            0x00u8
        } else {
            0x01u8
        };
        let first = 0xC0 | (packet_type << 4) | 0x03; // pn_len - 1 == 3

        let mut header = Vec::new();
        header.push(first);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid len
        header.push(0); // token len
        let payload_len = (pn_bytes.len() + plaintext.len() + 16) as u64;
        quic::encode_varint(payload_len, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let nonce = quic::build_nonce(&keys.iv, u64::from(pn));
        let cipher = Aes128Gcm::new_from_slice(&keys.key).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);

        // Apply header protection
        let sample_offset = pn_offset + 4;
        let mask =
            quic::header_protection_mask(&keys.hp, &packet[sample_offset..sample_offset + 16]);
        packet[0] ^= mask[0] & 0x0F;
        for i in 0..4 {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn tls_single_and_fragmented_records() {
        let hs = build_client_hello_handshake("Sub.Example.COM.", &["h2", "http/1.1"]);
        let single = wrap_tls_records(&hs, 1024);
        assert_eq!(
            parse_tls_client_hello(&single),
            ParseStatus::Complete(TlsHelloInfo {
                sni: Some("sub.example.com".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
            })
        );

        let fragmented = wrap_tls_records(&hs, 17);
        assert_eq!(
            parse_tls_client_hello(&fragmented),
            ParseStatus::Complete(TlsHelloInfo {
                sni: Some("sub.example.com".into()),
                alpn: vec!["h2".into(), "http/1.1".into()],
            })
        );

        assert!(matches!(
            parse_tls_client_hello(&fragmented[..20]),
            ParseStatus::NeedMore(_)
        ));
        assert_eq!(
            parse_tls_client_hello(b"NOT_TLS_BYTES"),
            ParseStatus::NotMatch
        );
    }

    #[test]
    fn http_host_extraction() {
        let req =
            b"GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nHost: API.Example.com:8443\r\n\r\n";
        assert_eq!(
            parse_http_host(req),
            ParseStatus::Complete("api.example.com".into())
        );

        let ipv6 = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
        assert_eq!(
            parse_http_host(ipv6),
            ParseStatus::Complete("2001:db8::1".into())
        );
    }

    #[test]
    fn quic_v1_and_v2_initial_with_out_of_order_crypto_frames() {
        let hs = build_client_hello_handshake("Quic.Nebula.Dev.", &["h3"]);
        let split = hs.len() / 2;

        // Place second fragment before first fragment, preceded by PADDING and PING.
        let mut frames = Vec::new();
        frames.push(0x00); // PADDING
        frames.push(0x01); // PING
        frames.push(0x06); // CRYPTO fragment 2 (out of order)
        quic::encode_varint(split as u64, &mut frames);
        quic::encode_varint((hs.len() - split) as u64, &mut frames);
        frames.extend_from_slice(&hs[split..]);
        frames.push(0x06); // CRYPTO fragment 1
        quic::encode_varint(0, &mut frames);
        quic::encode_varint(split as u64, &mut frames);
        frames.extend_from_slice(&hs[..split]);

        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        for version in [QUIC_VERSION_1, QUIC_VERSION_2] {
            let pkt = build_encrypted_quic_initial(version, &dcid, 7, &frames);
            let parsed = parse_quic_initial_sni(&pkt)
                .expect("decrypt ok")
                .expect("sni present");
            assert_eq!(parsed.sni.as_deref(), Some("quic.nebula.dev"));
            assert_eq!(parsed.alpn, vec!["h3".to_string()]);
        }
    }

    #[tokio::test]
    async fn peek_stream_preserves_every_byte_after_sniff() {
        let hs = build_client_hello_handshake("preserve.example.com", &["h2"]);
        let mut wire = wrap_tls_records(&hs, 1024);
        wire.extend_from_slice(b"trailing-application-bytes");

        let (mut writer, reader) = tokio::io::duplex(4096);
        let expected = wire.clone();
        tokio::spawn(async move {
            writer.write_all(&wire).await.unwrap();
            writer.shutdown().await.unwrap();
        });

        let sniffer = Sniffer::new(SnifferConfig::default());
        let meta = SessionMetadata::new(
            "mixed",
            "mixed",
            Network::Tcp,
            "127.0.0.1:50000".parse().unwrap(),
            TargetAddr::from_socket_addr("1.1.1.1:443".parse().unwrap()),
        );
        let (mut peek, res) = sniffer.sniff_tcp(reader, &meta).await.unwrap();
        let res = res.expect("must sniff TLS");
        assert_eq!(res.protocol, SniffProtocol::Tls);
        assert_eq!(res.host.as_deref(), Some("preserve.example.com"));
        assert_eq!(res.alpn.as_deref(), Some("h2"));

        let mut drained = Vec::new();
        peek.read_to_end(&mut drained).await.unwrap();
        assert_eq!(drained, expected);
    }

    #[test]
    fn should_sniff_for_skips_known_domain_when_not_needed() {
        let sniffer = Sniffer::new(SnifferConfig {
            enabled: true,
            override_destination: false,
            ..SnifferConfig::default()
        });
        let dom_meta = SessionMetadata::new(
            "mixed",
            "mixed",
            Network::Tcp,
            "127.0.0.1:50000".parse().unwrap(),
            TargetAddr::from_domain("example.com", 443),
        );
        assert!(!sniffer.should_sniff_for(&dom_meta, false));
        assert!(sniffer.should_sniff_for(&dom_meta, true));

        let sniffer_override = Sniffer::new(SnifferConfig {
            enabled: true,
            override_destination: true,
            ..SnifferConfig::default()
        });
        assert!(sniffer_override.should_sniff_for(&dom_meta, false));
    }
}
