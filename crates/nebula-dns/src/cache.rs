//! Concurrent LRU DNS cache with TTL clamping, zero-alloc lowercase lookups,
//! and stale-while-revalidate support.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lru::LruCache;
use nebula_core::normalize_domain_cow;
use parking_lot::Mutex;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

/// Cached DNS resolution result.
#[derive(Debug, Clone)]
pub struct CachedEntry {
    /// Resolved IP addresses shared via `Arc` to eliminate `Vec` cloning on cache hits.
    pub ips: Arc<[IpAddr]>,
    /// Original TTL clamped to `[min_ttl, max_ttl]`.
    pub ttl: Duration,
    /// Hard freshness expiry instant.
    pub expires_at: Instant,
    /// End of the stale-while-revalidate window.
    pub stale_until: Instant,
}

impl CachedEntry {
    /// Returns remaining freshness TTL in whole seconds (minimum 1).
    pub fn remaining_ttl_secs(&self) -> u32 {
        self.remaining_ttl_at(Instant::now())
    }

    pub(crate) fn remaining_ttl_at(&self, now: Instant) -> u32 {
        self.expires_at
            .saturating_duration_since(now)
            .as_secs()
            .clamp(1, u64::from(u32::MAX)) as u32
    }
}

/// Outcome of querying [`DnsCache`].
#[derive(Debug, Clone)]
pub enum CacheLookup {
    /// Fresh cache hit.
    Hit(CachedEntry),
    /// Expired entry still within stale-while-revalidate window.
    Stale(CachedEntry),
    /// Missing or completely expired entry.
    Miss,
}

#[derive(Default)]
struct DomainRecords {
    a: Option<CachedEntry>,
    aaaa: Option<CachedEntry>,
    other: Vec<(u16, CachedEntry)>,
}

impl DomainRecords {
    fn get_mut(&mut self, qtype: u16) -> Option<&mut Option<CachedEntry>> {
        match qtype {
            QTYPE_A => Some(&mut self.a),
            QTYPE_AAAA => Some(&mut self.aaaa),
            _ => None,
        }
    }

    fn get_cloned(&self, qtype: u16) -> Option<CachedEntry> {
        match qtype {
            QTYPE_A => self.a.clone(),
            QTYPE_AAAA => self.aaaa.clone(),
            other => self
                .other
                .iter()
                .find(|(t, _)| *t == other)
                .map(|(_, e)| e.clone()),
        }
    }

    fn remove(&mut self, qtype: u16) {
        match qtype {
            QTYPE_A => self.a = None,
            QTYPE_AAAA => self.aaaa = None,
            other => self.other.retain(|(t, _)| *t != other),
        }
    }

    fn is_empty(&self) -> bool {
        self.a.is_none() && self.aaaa.is_none() && self.other.is_empty()
    }

    fn len(&self) -> usize {
        usize::from(self.a.is_some()) + usize::from(self.aaaa.is_some()) + self.other.len()
    }
}

/// Concurrent LRU DNS cache keyed by normalized domain string (zero-alloc on lowercase hits).
pub struct DnsCache {
    entries: Mutex<LruCache<String, DomainRecords>>,
    min_ttl: u32,
    max_ttl: u32,
    swr_window: Duration,
}

impl DnsCache {
    /// Creates a new DNS cache.
    pub fn new(capacity: usize, min_ttl: u32, max_ttl: u32, swr_secs: u64) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap();
        let max_ttl = max_ttl.max(min_ttl);
        Self {
            entries: Mutex::new(LruCache::new(cap)),
            min_ttl,
            max_ttl,
            swr_window: Duration::from_secs(swr_secs),
        }
    }

    /// Looks up a domain and record type at the current instant.
    pub fn get(&self, domain: &str, qtype: u16) -> CacheLookup {
        self.get_at(domain, qtype, Instant::now())
    }

    /// Looks up a domain and record type at a caller-supplied instant (useful for deterministic tests).
    pub fn get_at(&self, domain: &str, qtype: u16, now: Instant) -> CacheLookup {
        let norm = normalize_domain_cow(domain);
        self.get_normalized_at(norm.as_ref(), qtype, now)
    }

    pub(crate) fn get_normalized_at(&self, norm: &str, qtype: u16, now: Instant) -> CacheLookup {
        let mut cache = self.entries.lock();
        let Some(entry) = cache.get(norm).and_then(|r| r.get_cloned(qtype)) else {
            return CacheLookup::Miss;
        };
        if now <= entry.expires_at {
            CacheLookup::Hit(entry)
        } else if now <= entry.stale_until {
            CacheLookup::Stale(entry)
        } else {
            if let Some(rec) = cache.get_mut(norm) {
                rec.remove(qtype);
                if rec.is_empty() {
                    cache.pop(norm);
                }
            }
            CacheLookup::Miss
        }
    }

    /// Inserts an entry while clamping `raw_ttl_secs` into `[min_ttl, max_ttl]`.
    pub fn insert(
        &self,
        domain: &str,
        qtype: u16,
        ips: impl Into<Arc<[IpAddr]>>,
        raw_ttl_secs: u32,
    ) {
        self.insert_at(domain, qtype, ips, raw_ttl_secs, Instant::now());
    }

    /// Inserts an entry at a caller-supplied instant.
    pub fn insert_at(
        &self,
        domain: &str,
        qtype: u16,
        ips: impl Into<Arc<[IpAddr]>>,
        raw_ttl_secs: u32,
        now: Instant,
    ) {
        let clamped = raw_ttl_secs.clamp(self.min_ttl, self.max_ttl);
        let ttl = Duration::from_secs(u64::from(clamped));
        let expires_at = now + ttl;
        let stale_until = expires_at + self.swr_window;
        let record = CachedEntry {
            ips: ips.into(),
            ttl,
            expires_at,
            stale_until,
        };
        let norm = normalize_domain_cow(domain);
        let mut cache = self.entries.lock();
        if let Some(rec) = cache.get_mut(norm.as_ref()) {
            if let Some(slot) = rec.get_mut(qtype) {
                *slot = Some(record);
            } else if let Some((_, existing)) = rec.other.iter_mut().find(|(t, _)| *t == qtype) {
                *existing = record;
            } else {
                if rec.other.len() >= 8 {
                    rec.other.remove(0);
                }
                rec.other.push((qtype, record));
            }
            return;
        }
        let mut rec = DomainRecords::default();
        if let Some(slot) = rec.get_mut(qtype) {
            *slot = Some(record);
        } else {
            rec.other.push((qtype, record));
        }
        cache.put(norm.into_owned(), rec);
    }

    /// Clears all cached entries.
    pub fn flush(&self) {
        self.entries.lock().clear();
    }

    /// Returns the total number of stored `(domain, qtype)` records.
    pub fn len(&self) -> usize {
        self.entries.lock().iter().map(|(_, r)| r.len()).sum()
    }

    /// Returns `true` if no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }
}
