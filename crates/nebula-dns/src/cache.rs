//! Concurrent LRU DNS cache with TTL clamping and stale-while-revalidate support.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use lru::LruCache;
use nebula_core::normalize_domain;
use parking_lot::Mutex;

/// Cached DNS resolution result.
#[derive(Debug, Clone)]
pub struct CachedEntry {
    /// Resolved IP addresses.
    pub ips: Vec<IpAddr>,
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
        self.expires_at
            .saturating_duration_since(Instant::now())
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

/// Concurrent LRU DNS cache keyed by `(normalized_domain, qtype_u16)`.
pub struct DnsCache {
    entries: Mutex<LruCache<(String, u16), CachedEntry>>,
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
        let key = (normalize_domain(domain), qtype);
        let mut cache = self.entries.lock();
        let Some(entry) = cache.get(&key).cloned() else {
            return CacheLookup::Miss;
        };
        if now <= entry.expires_at {
            CacheLookup::Hit(entry)
        } else if now <= entry.stale_until {
            CacheLookup::Stale(entry)
        } else {
            cache.pop(&key);
            CacheLookup::Miss
        }
    }

    /// Inserts an entry while clamping `raw_ttl_secs` into `[min_ttl, max_ttl]`.
    pub fn insert(&self, domain: &str, qtype: u16, ips: Vec<IpAddr>, raw_ttl_secs: u32) {
        self.insert_at(domain, qtype, ips, raw_ttl_secs, Instant::now());
    }

    /// Inserts an entry at a caller-supplied instant.
    pub fn insert_at(
        &self,
        domain: &str,
        qtype: u16,
        ips: Vec<IpAddr>,
        raw_ttl_secs: u32,
        now: Instant,
    ) {
        let clamped = raw_ttl_secs.clamp(self.min_ttl, self.max_ttl);
        let ttl = Duration::from_secs(u64::from(clamped));
        let expires_at = now + ttl;
        let stale_until = expires_at + self.swr_window;
        let key = (normalize_domain(domain), qtype);
        self.entries.lock().put(
            key,
            CachedEntry {
                ips,
                ttl,
                expires_at,
                stale_until,
            },
        );
    }

    /// Clears all cached entries.
    pub fn flush(&self) {
        self.entries.lock().clear();
    }

    /// Returns the number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    /// Returns `true` if no entries are cached.
    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }
}
