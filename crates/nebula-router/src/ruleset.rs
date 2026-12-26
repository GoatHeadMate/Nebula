//! Compact Nebula binary Rule-Set (`.nrs`) codec and text rule-set parser.
//!
//! Wire header layout:
//! - Magic: `b"NRS1"` (4 bytes)
//! - Version: `u16` LE (1)
//! - Flags: `u16` LE (`bit 0` = deflate compressed)
//! - Kind: `u8` (`0` = Domain, `1` = IpCidr, `2` = Mixed)
//! - CRC32: `u32` LE over the uncompressed payload bytes
//! - Payload bytes (raw or flate2 deflate compressed)

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

use crc32fast::Hasher;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nebula_core::{NebulaError, Result, normalize_domain};

use crate::domain::DomainMatcher;
use crate::ip::IpCidrTrie;

const NRS_MAGIC: &[u8; 4] = b"NRS1";
const NRS_VERSION: u16 = 1;
const FLAG_COMPRESSED: u16 = 0x0001;
const HEADER_LEN: usize = 4 + 2 + 2 + 1 + 4;

/// Content category of a rule-set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleSetKind {
    /// Domain rules only.
    Domain = 0,
    /// IP CIDR rules only.
    IpCidr = 1,
    /// Combined domain and IP CIDR rules.
    Mixed = 2,
}

impl RuleSetKind {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::Domain),
            1 => Ok(Self::IpCidr),
            2 => Ok(Self::Mixed),
            other => Err(NebulaError::Route(format!(
                "unknown .nrs kind byte: {other}"
            ))),
        }
    }
}

/// Uncompiled source data for a rule-set.
#[derive(Debug, Clone)]
pub struct RuleSetSource {
    /// Rule-set kind.
    pub kind: RuleSetKind,
    /// Exact domains.
    pub exact_domains: Vec<String>,
    /// Domain suffixes.
    pub suffix_domains: Vec<String>,
    /// Substring keywords.
    pub keywords: Vec<String>,
    /// Regex patterns.
    pub regexes: Vec<String>,
    /// IPv4 CIDR entries `(network_u32, prefix_len)`.
    pub ipv4_cidrs: Vec<(u32, u8)>,
    /// IPv6 CIDR entries `(network_u128, prefix_len)`.
    pub ipv6_cidrs: Vec<(u128, u8)>,
}

impl RuleSetSource {
    /// Creates an empty rule-set source of the specified kind.
    pub fn new(kind: RuleSetKind) -> Self {
        Self {
            kind,
            exact_domains: Vec::new(),
            suffix_domains: Vec::new(),
            keywords: Vec::new(),
            regexes: Vec::new(),
            ipv4_cidrs: Vec::new(),
            ipv6_cidrs: Vec::new(),
        }
    }

    /// Compiles this source directly into an in-memory [`CompiledRuleSet`].
    pub fn compile(&self) -> Result<CompiledRuleSet> {
        let mut db = DomainMatcher::builder();
        for d in &self.exact_domains {
            db.add_exact(d);
        }
        for s in &self.suffix_domains {
            db.add_suffix(s);
        }
        for k in &self.keywords {
            db.add_keyword(k);
        }
        for r in &self.regexes {
            db.add_regex(r);
        }
        let domains = db.build()?;

        let mut ips = IpCidrTrie::new();
        for &(net, prefix) in &self.ipv4_cidrs {
            let cidr = Ipv4Net::new(Ipv4Addr::from(net), prefix)
                .map_err(|e| NebulaError::Route(format!("invalid IPv4 CIDR in rule-set: {e}")))?;
            ips.insert(IpNet::V4(cidr));
        }
        for &(net, prefix) in &self.ipv6_cidrs {
            let cidr = Ipv6Net::new(Ipv6Addr::from(net), prefix)
                .map_err(|e| NebulaError::Route(format!("invalid IPv6 CIDR in rule-set: {e}")))?;
            ips.insert(IpNet::V6(cidr));
        }

        let has_ips = !ips.is_empty();
        let rule_count = self.exact_domains.len()
            + self.suffix_domains.len()
            + self.keywords.len()
            + self.regexes.len()
            + self.ipv4_cidrs.len()
            + self.ipv6_cidrs.len();
        Ok(CompiledRuleSet {
            kind: self.kind,
            domains,
            ips,
            has_ips,
            rule_count,
        })
    }
}

/// Immutable compiled rule-set ready for zero-allocation rule evaluation.
#[derive(Debug)]
pub struct CompiledRuleSet {
    /// Content kind.
    pub kind: RuleSetKind,
    /// Compiled domain matcher.
    pub domains: DomainMatcher,
    /// Compiled IP CIDR trie.
    pub ips: IpCidrTrie,
    /// Cached flag indicating whether IP evaluation is needed.
    pub has_ips: bool,
    /// Total number of compiled entries in this rule-set.
    pub rule_count: usize,
}

impl CompiledRuleSet {
    /// Checks if a domain matches this rule-set.
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.domains.matches(domain)
    }

    /// Checks if an IP matches this rule-set.
    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        self.has_ips && self.ips.contains(ip)
    }
}

/// Encodes a [`RuleSetSource`] into the compact binary `.nrs` format.
pub fn compile_nrs(source: &RuleSetSource, compress: bool) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    encode_string_vec(&source.exact_domains, &mut payload)?;
    encode_string_vec(&source.suffix_domains, &mut payload)?;
    encode_string_vec(&source.keywords, &mut payload)?;
    encode_string_vec(&source.regexes, &mut payload)?;

    write_u32(source.ipv4_cidrs.len(), &mut payload)?;
    for &(net, prefix) in &source.ipv4_cidrs {
        payload.extend_from_slice(&net.to_le_bytes());
        payload.push(prefix);
    }

    write_u32(source.ipv6_cidrs.len(), &mut payload)?;
    for &(net, prefix) in &source.ipv6_cidrs {
        payload.extend_from_slice(&net.to_le_bytes());
        payload.push(prefix);
    }

    let mut hasher = Hasher::new();
    hasher.update(&payload);
    let crc = hasher.finalize();

    let (flags, body) = if compress {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&payload)?;
        (FLAG_COMPRESSED, encoder.finish()?)
    } else {
        (0u16, payload)
    };

    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(NRS_MAGIC);
    out.extend_from_slice(&NRS_VERSION.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.push(source.kind as u8);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decodes and validates a binary `.nrs` rule-set and compiles it into memory.
pub fn decode_nrs(bytes: &[u8]) -> Result<CompiledRuleSet> {
    if bytes.len() < HEADER_LEN {
        return Err(NebulaError::Route("truncated .nrs header".into()));
    }
    if &bytes[..4] != NRS_MAGIC {
        return Err(NebulaError::Route("invalid .nrs magic header".into()));
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != NRS_VERSION {
        return Err(NebulaError::Route(format!(
            "unsupported .nrs version: {version}"
        )));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let kind = RuleSetKind::from_byte(bytes[8])?;
    let expected_crc = u32::from_le_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]);
    let body = &bytes[HEADER_LEN..];

    const MAX_NRS_UNCOMPRESSED: usize = 64 * 1024 * 1024;
    let payload = if (flags & FLAG_COMPRESSED) != 0 {
        let mut decoder = DeflateDecoder::new(body).take((MAX_NRS_UNCOMPRESSED + 1) as u64);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| NebulaError::Route(format!(".nrs inflate failed: {e}")))?;
        if out.len() > MAX_NRS_UNCOMPRESSED {
            return Err(NebulaError::Route(
                ".nrs decompressed payload exceeds 64 MiB limit".into(),
            ));
        }
        out
    } else {
        if body.len() > MAX_NRS_UNCOMPRESSED {
            return Err(NebulaError::Route(
                ".nrs payload exceeds 64 MiB limit".into(),
            ));
        }
        body.to_vec()
    };

    let mut hasher = Hasher::new();
    hasher.update(&payload);
    let actual_crc = hasher.finalize();
    if actual_crc != expected_crc {
        return Err(NebulaError::Route(format!(
            ".nrs CRC32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        )));
    }

    let mut cursor = 0usize;
    let exact_domains = decode_string_vec(&payload, &mut cursor)?;
    let suffix_domains = decode_string_vec(&payload, &mut cursor)?;
    let keywords = decode_string_vec(&payload, &mut cursor)?;
    let regexes = decode_string_vec(&payload, &mut cursor)?;

    let v4_count = read_u32(&payload, &mut cursor)? as usize;
    let rem_v4 = payload.len().saturating_sub(cursor);
    if v4_count > rem_v4 / 5 {
        return Err(NebulaError::Route(
            "truncated IPv4 CIDR section in .nrs".into(),
        ));
    }
    let mut ipv4_cidrs = Vec::with_capacity(v4_count);
    for _ in 0..v4_count {
        if cursor.checked_add(5).is_none_or(|e| e > payload.len()) {
            return Err(NebulaError::Route(
                "truncated IPv4 CIDR entry in .nrs".into(),
            ));
        }
        let net = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().unwrap());
        let prefix = payload[cursor + 4];
        cursor += 5;
        ipv4_cidrs.push((net, prefix));
    }

    let v6_count = read_u32(&payload, &mut cursor)? as usize;
    let rem_v6 = payload.len().saturating_sub(cursor);
    if v6_count > rem_v6 / 17 {
        return Err(NebulaError::Route(
            "truncated IPv6 CIDR section in .nrs".into(),
        ));
    }
    let mut ipv6_cidrs = Vec::with_capacity(v6_count);
    for _ in 0..v6_count {
        if cursor.checked_add(17).is_none_or(|e| e > payload.len()) {
            return Err(NebulaError::Route(
                "truncated IPv6 CIDR entry in .nrs".into(),
            ));
        }
        let net = u128::from_le_bytes(payload[cursor..cursor + 16].try_into().unwrap());
        let prefix = payload[cursor + 16];
        cursor += 17;
        ipv6_cidrs.push((net, prefix));
    }

    let source = RuleSetSource {
        kind,
        exact_domains,
        suffix_domains,
        keywords,
        regexes,
        ipv4_cidrs,
        ipv6_cidrs,
    };
    source.compile()
}

/// Parses a plain-text or Clash/mihomo YAML `payload:` rule-set supporting comments (`#`),
/// `DOMAIN,`, `DOMAIN-SUFFIX,`, `DOMAIN-KEYWORD,`, `DOMAIN-REGEX,`, `IP-CIDR,`, `IP-CIDR6,`,
/// `+.domain`, `*.domain`, bare domains, and IP/CIDRs.
pub fn parse_text_ruleset(text: &str, kind: RuleSetKind) -> Result<RuleSetSource> {
    let mut src = RuleSetSource::new(kind);

    for raw_line in text.lines() {
        let mut line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.eq_ignore_ascii_case("payload:")
        {
            continue;
        }
        if let Some(after_dash) = line.strip_prefix("- ") {
            line = after_dash.trim();
        }
        if (line.starts_with('\'') && line.ends_with('\'') && line.len() >= 2)
            || (line.starts_with('"') && line.ends_with('"') && line.len() >= 2)
        {
            line = line[1..line.len() - 1].trim();
        }
        let lower = line.to_ascii_lowercase();
        if lower.ends_with(",no-resolve") || lower.ends_with(",no_resolve") {
            line = line[..line.len() - 11].trim();
        }
        if line.is_empty() {
            continue;
        }

        let upper = line.to_ascii_uppercase();
        if upper.starts_with("DOMAIN,") {
            src.exact_domains.push(normalize_domain(&line[7..]));
        } else if upper.starts_with("DOMAIN-SUFFIX,") {
            src.suffix_domains.push(normalize_domain(&line[14..]));
        } else if upper.starts_with("DOMAIN-KEYWORD,") {
            src.keywords.push(line[15..].trim().to_ascii_lowercase());
        } else if upper.starts_with("DOMAIN-REGEX,") {
            src.regexes.push(line[13..].trim().to_string());
        } else if upper.starts_with("IP-CIDR,") {
            let rest = &line[8..];
            let cidr_str = rest.split(',').next().unwrap_or(rest).trim();
            push_ipnet(&mut src, cidr_str)?;
        } else if upper.starts_with("IP-CIDR6,") {
            let rest = &line[9..];
            let cidr_str = rest.split(',').next().unwrap_or(rest).trim();
            push_ipnet(&mut src, cidr_str)?;
        } else if line.contains(',') {
            // Skip unsupported classical rules (e.g., PROCESS-NAME, DST-PORT, GEOIP)
            // instead of silently treating them as exact domain entries.
            continue;
        } else if let Ok(net) = line.parse::<IpNet>() {
            push_parsed_ipnet(&mut src, net);
        } else if let Ok(ip) = line.parse::<std::net::IpAddr>() {
            push_parsed_ipnet(&mut src, IpNet::from(ip));
        } else if line.starts_with("+.") || line.starts_with("*.") || line.starts_with('.') {
            src.suffix_domains.push(line.to_string());
        } else {
            src.exact_domains.push(normalize_domain(line));
        }
    }

    Ok(src)
}

fn push_ipnet(src: &mut RuleSetSource, raw: &str) -> Result<()> {
    let net: IpNet = raw
        .parse()
        .map_err(|e| NebulaError::Route(format!("invalid CIDR '{raw}' in ruleset: {e}")))?;
    push_parsed_ipnet(src, net);
    Ok(())
}

fn push_parsed_ipnet(src: &mut RuleSetSource, net: IpNet) {
    match net {
        IpNet::V4(v4) => src
            .ipv4_cidrs
            .push((u32::from(v4.network()), v4.prefix_len())),
        IpNet::V6(v6) => src
            .ipv6_cidrs
            .push((u128::from(v6.network()), v6.prefix_len())),
    }
}

fn write_u32(val: usize, out: &mut Vec<u8>) -> Result<()> {
    let v = u32::try_from(val)
        .map_err(|_| NebulaError::Route("rule-set section exceeds u32 count".into()))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32> {
    let end = cursor
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| NebulaError::Route("unexpected EOF in .nrs payload".into()))?;
    let val = u32::from_le_bytes(buf[*cursor..end].try_into().unwrap());
    *cursor = end;
    Ok(val)
}

fn encode_string_vec(items: &[String], out: &mut Vec<u8>) -> Result<()> {
    write_u32(items.len(), out)?;
    for item in items {
        let bytes = item.as_bytes();
        write_u32(bytes.len(), out)?;
        out.extend_from_slice(bytes);
    }
    Ok(())
}

fn decode_string_vec(buf: &[u8], cursor: &mut usize) -> Result<Vec<String>> {
    let count = read_u32(buf, cursor)? as usize;
    let rem = buf.len().saturating_sub(*cursor);
    if count > rem / 4 {
        return Err(NebulaError::Route(
            "truncated string list in .nrs payload".into(),
        ));
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let len = read_u32(buf, cursor)? as usize;
        let end = cursor
            .checked_add(len)
            .filter(|&e| e <= buf.len())
            .ok_or_else(|| NebulaError::Route("truncated string in .nrs payload".into()))?;
        let s = std::str::from_utf8(&buf[*cursor..end])
            .map_err(|e| NebulaError::Route(format!("invalid UTF-8 in .nrs payload: {e}")))?
            .to_string();
        *cursor += len;
        items.push(s);
    }
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_nrs(flags: u16, kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut h = Hasher::new();
        h.update(payload);
        let crc = h.finalize();
        let body = if (flags & FLAG_COMPRESSED) != 0 {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(payload).unwrap();
            enc.finish().unwrap()
        } else {
            payload.to_vec()
        };
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(NRS_MAGIC);
        out.extend_from_slice(&NRS_VERSION.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.push(kind);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn nrs_rejects_huge_v6_count_and_zip_bomb() {
        // 5 zero counts + v6_count = u32::MAX
        let mut payload = vec![0u8; 20];
        payload.extend_from_slice(&u32::MAX.to_le_bytes());
        let raw = build_nrs(0, RuleSetKind::IpCidr as u8, &payload);
        assert!(decode_nrs(&raw).is_err(), "v6_count = u32::MAX must fail");

        // 65 MiB zero payload compresses tiny (< 100 KiB) but exceeds 64 MiB inflate cap.
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![0u8; 64 * 1024];
        let mut h = Hasher::new();
        for _ in 0..(65 * 16) {
            enc.write_all(&chunk).unwrap();
            h.update(&chunk);
        }
        let deflated = enc.finish().unwrap();
        let mut bomb = Vec::with_capacity(HEADER_LEN + deflated.len());
        bomb.extend_from_slice(NRS_MAGIC);
        bomb.extend_from_slice(&NRS_VERSION.to_le_bytes());
        bomb.extend_from_slice(&FLAG_COMPRESSED.to_le_bytes());
        bomb.push(RuleSetKind::Domain as u8);
        bomb.extend_from_slice(&h.finalize().to_le_bytes());
        bomb.extend_from_slice(&deflated);
        assert!(
            decode_nrs(&bomb).is_err(),
            ".nrs payload inflating past 64 MiB must be rejected"
        );
    }
}
