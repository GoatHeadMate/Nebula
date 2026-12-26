//! GeoIP MMDB reader and GeoSite category rule-set loader.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use maxminddb::{Reader, geoip2};
use nebula_core::{NebulaError, Result};

use crate::ruleset::{CompiledRuleSet, RuleSetKind, RuleSetSource, decode_nrs, parse_text_ruleset};

/// GeoIP country database backed by MaxMind MMDB format.
pub struct GeoIpDb {
    reader: Reader<Vec<u8>>,
}

impl GeoIpDb {
    /// Opens an MMDB database file from disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        Self::from_bytes(bytes)
    }

    /// Loads an MMDB database from an in-memory byte vector.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let reader = Reader::from_source(bytes)
            .map_err(|e| NebulaError::Route(format!("failed to load GeoIP MMDB: {e}")))?;
        Ok(Self { reader })
    }

    /// Returns the uppercased ISO 3166-1 country code (e.g., `"CN"`, `"US"`) for `ip`.
    pub fn lookup_country(&self, ip: IpAddr) -> Option<String> {
        let record: geoip2::Country = self.reader.lookup(ip).ok()?;
        record
            .country
            .and_then(|c| c.iso_code)
            .map(|code| code.to_ascii_uppercase())
    }

    /// Zero-allocation check whether `ip` belongs to ISO country code `expected`.
    #[inline]
    pub fn matches_country(&self, ip: IpAddr, expected: &str) -> bool {
        let Ok(record) = self.reader.lookup::<geoip2::Country>(ip) else {
            return false;
        };
        record
            .country
            .and_then(|c| c.iso_code)
            .is_some_and(|code| code.eq_ignore_ascii_case(expected))
    }
}

/// In-memory map of GeoSite category names to compiled rule-sets.
#[derive(Debug, Default)]
pub struct GeoSiteDb {
    categories: HashMap<String, Arc<CompiledRuleSet>>,
}

impl GeoSiteDb {
    /// Creates an empty GeoSite database.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a compiled category rule-set under a normalized lowercase name.
    pub fn insert(&mut self, category: impl Into<String>, ruleset: Arc<CompiledRuleSet>) {
        self.categories
            .insert(category.into().to_ascii_lowercase(), ruleset);
    }

    /// Loads all `.nrs` and `.txt` files from `dir` using the file stem as category name.
    pub fn load_dir(dir: &Path) -> Result<Self> {
        let mut db = Self::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());
            match ext.as_deref() {
                Some("nrs") => {
                    let raw = std::fs::read(&path)?;
                    let compiled = decode_nrs(&raw)?;
                    db.insert(stem, Arc::new(compiled));
                }
                Some("txt") => {
                    let text = std::fs::read_to_string(&path)?;
                    let parsed = parse_text_ruleset(&text, RuleSetKind::Domain)?;
                    db.insert(stem, Arc::new(parsed.compile()?));
                }
                _ => {}
            }
        }
        Ok(db)
    }

    /// Returns `true` if `domain` belongs to the given GeoSite `category`.
    pub fn matches(&self, category: &str, domain: &str) -> bool {
        let key: std::borrow::Cow<'_, str> = if category.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(category.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(category)
        };
        self.categories
            .get(key.as_ref())
            .is_some_and(|set| set.matches_domain(domain))
    }

    /// Returns the number of loaded GeoSite categories (including `@attr` subsets).
    pub fn len(&self) -> usize {
        self.categories.len()
    }

    /// Returns `true` if no GeoSite categories are loaded.
    pub fn is_empty(&self) -> bool {
        self.categories.is_empty()
    }

    /// Loads a V2Ray / MetaCubeX binary `geosite.dat` protobuf file from disk.
    pub fn from_dat_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        Self::from_dat_bytes(&bytes)
    }

    /// Decodes a V2Ray / MetaCubeX binary `geosite.dat` protobuf buffer in pure Rust.
    ///
    /// Wire layout:
    /// - `GeoSiteList`: repeated field 1 (LD) = `GeoSite`
    /// - `GeoSite`: field 1 (string) = `country_code`, repeated field 2 (LD) = `Domain`
    /// - `Domain`: field 1 (varint: `0=Plain/keyword`, `1=Regex`, `2=RootDomain/suffix`, `3=Full/exact`),
    ///   field 2 (string) = `value`, repeated field 3 (LD) = `Attribute { field 1 string key }`
    pub fn from_dat_bytes(bytes: &[u8]) -> Result<Self> {
        let mut db = Self::new();
        let mut cursor = 0usize;

        while cursor < bytes.len() {
            let (field_num, wire_type) = pb_read_tag(bytes, &mut cursor)?;
            if field_num == 1 && wire_type == 2 {
                let entry_slice = pb_read_bytes(bytes, &mut cursor)?;
                decode_geosite_entry(entry_slice, &mut db)?;
            } else {
                pb_skip_field(bytes, &mut cursor, wire_type)?;
            }
        }
        Ok(db)
    }
}

fn decode_geosite_entry(buf: &[u8], db: &mut GeoSiteDb) -> Result<()> {
    let mut cursor = 0usize;
    let mut code = String::new();
    let mut base_src = RuleSetSource::new(RuleSetKind::Domain);
    let mut attr_sources: HashMap<String, RuleSetSource> = HashMap::new();

    while cursor < buf.len() {
        let (field_num, wire_type) = pb_read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => {
                code = pb_read_string(buf, &mut cursor)?.to_ascii_lowercase();
            }
            (2, 2) => {
                let dom_buf = pb_read_bytes(buf, &mut cursor)?;
                let (dtype, value, attrs) = decode_geosite_domain(dom_buf)?;
                if !value.is_empty() {
                    push_geosite_domain(&mut base_src, dtype, &value);
                    for attr in attrs {
                        let attr_src = attr_sources
                            .entry(attr)
                            .or_insert_with(|| RuleSetSource::new(RuleSetKind::Domain));
                        push_geosite_domain(attr_src, dtype, &value);
                    }
                }
            }
            _ => pb_skip_field(buf, &mut cursor, wire_type)?,
        }
    }

    if !code.is_empty() {
        db.insert(code.clone(), Arc::new(base_src.compile()?));
        for (attr, src) in attr_sources {
            db.insert(format!("{code}@{attr}"), Arc::new(src.compile()?));
        }
    }
    Ok(())
}

fn decode_geosite_domain(buf: &[u8]) -> Result<(u64, String, Vec<String>)> {
    let mut cursor = 0usize;
    let mut dtype = 0u64;
    let mut value = String::new();
    let mut attrs = Vec::new();

    while cursor < buf.len() {
        let (field_num, wire_type) = pb_read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 0) => dtype = pb_read_varint(buf, &mut cursor)?,
            (2, 2) => value = pb_read_string(buf, &mut cursor)?,
            (3, 2) => {
                let attr_buf = pb_read_bytes(buf, &mut cursor)?;
                let mut ac = 0usize;
                while ac < attr_buf.len() {
                    let (af, aw) = pb_read_tag(attr_buf, &mut ac)?;
                    if af == 1 && aw == 2 {
                        attrs.push(pb_read_string(attr_buf, &mut ac)?.to_ascii_lowercase());
                    } else {
                        pb_skip_field(attr_buf, &mut ac, aw)?;
                    }
                }
            }
            _ => pb_skip_field(buf, &mut cursor, wire_type)?,
        }
    }
    Ok((dtype, value, attrs))
}

fn push_geosite_domain(src: &mut RuleSetSource, dtype: u64, value: &str) {
    match dtype {
        0 => src.keywords.push(value.trim().to_ascii_lowercase()),
        1 => src.regexes.push(value.trim().to_string()),
        2 => src.suffix_domains.push(value.trim().to_string()),
        3 => src.exact_domains.push(value.trim().to_ascii_lowercase()),
        _ => {}
    }
}

fn pb_read_varint(buf: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        if *cursor >= buf.len() {
            return Err(NebulaError::Route(
                "unexpected EOF in protobuf varint".into(),
            ));
        }
        let b = buf[*cursor];
        *cursor += 1;
        val |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 70 {
            return Err(NebulaError::Route("protobuf varint overflow".into()));
        }
    }
}

fn pb_read_tag(buf: &[u8], cursor: &mut usize) -> Result<(u64, u64)> {
    let tag = pb_read_varint(buf, cursor)?;
    Ok((tag >> 3, tag & 0x07))
}

fn pb_read_bytes<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8]> {
    let len_u64 = pb_read_varint(buf, cursor)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| NebulaError::Route("protobuf field length overflow".into()))?;
    let end = cursor
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| NebulaError::Route("truncated length-delimited protobuf field".into()))?;
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn pb_read_string(buf: &[u8], cursor: &mut usize) -> Result<String> {
    let slice = pb_read_bytes(buf, cursor)?;
    std::str::from_utf8(slice)
        .map(str::to_string)
        .map_err(|e| NebulaError::Route(format!("invalid UTF-8 in geosite.dat: {e}")))
}

fn pb_skip_field(buf: &[u8], cursor: &mut usize, wire_type: u64) -> Result<()> {
    match wire_type {
        0 => {
            let _ = pb_read_varint(buf, cursor)?;
        }
        1 => {
            if *cursor + 8 > buf.len() {
                return Err(NebulaError::Route("truncated 64-bit protobuf field".into()));
            }
            *cursor += 8;
        }
        2 => {
            let _ = pb_read_bytes(buf, cursor)?;
        }
        5 => {
            if *cursor + 4 > buf.len() {
                return Err(NebulaError::Route("truncated 32-bit protobuf field".into()));
            }
            *cursor += 4;
        }
        other => {
            return Err(NebulaError::Route(format!(
                "unsupported protobuf wire type {other} in geosite.dat"
            )));
        }
    }
    Ok(())
}
