//! GeoIP MMDB reader and GeoSite category rule-set loader.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use maxminddb::{Reader, geoip2};
use nebula_core::{NebulaError, Result};

use crate::ruleset::{CompiledRuleSet, RuleSetKind, decode_nrs, parse_text_ruleset};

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
        self.categories
            .get(&category.to_ascii_lowercase())
            .is_some_and(|set| set.matches_domain(domain))
    }
}
