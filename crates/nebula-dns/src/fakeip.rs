//! Concurrent bidirectional Fake-IP CIDR pool with LRU eviction and JSON persistence.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::path::Path;

use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use nebula_config::FakeIpConfig;
use nebula_core::{NebulaError, Result, normalize_domain};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct PersistedFakeIp {
    v4: Vec<(String, Ipv4Addr)>,
    v6: Vec<(String, Ipv6Addr)>,
}

struct PoolState<Ip: Copy + Eq + std::hash::Hash> {
    start: u128,
    end: u128,
    next_cursor: u128,
    domain_to_ip: LruCache<String, Ip>,
    ip_to_domain: HashMap<Ip, String>,
}

impl<Ip: Copy + Eq + std::hash::Hash> PoolState<Ip> {
    fn new(start: u128, end: u128, capacity: usize) -> Self {
        let total = end.checked_sub(start).map_or(0, |d| d.saturating_add(1));
        let max_by_cidr = total.min(usize::MAX as u128) as usize;
        let effective = capacity.max(1).min(max_by_cidr.max(1));
        let cap = NonZeroUsize::new(effective).unwrap();
        Self {
            start,
            end,
            next_cursor: start,
            domain_to_ip: LruCache::new(cap),
            ip_to_domain: HashMap::new(),
        }
    }

    fn allocate(&mut self, domain: &str, to_ip: impl Fn(u128) -> Ip) -> Option<Ip> {
        if let Some(&existing) = self.domain_to_ip.get(domain) {
            return Some(existing);
        }

        let total = self.end.checked_sub(self.start)?.saturating_add(1);
        if total == 0 {
            return None;
        }

        // If at LRU capacity, evict the least-recently-used mapping and recycle its IP.
        let candidate_ip = if self.domain_to_ip.len() >= self.domain_to_ip.cap().get() {
            let (evicted_domain, recycled_ip) = self.domain_to_ip.pop_lru()?;
            self.ip_to_domain.remove(&recycled_ip);
            let _ = evicted_domain;
            recycled_ip
        } else {
            // Find the next unused address in the CIDR pool.
            let mut chosen = None;
            for _ in 0..total.min(u128::from(u32::MAX)) {
                let addr_val = self.next_cursor;
                self.next_cursor = if self.next_cursor >= self.end {
                    self.start
                } else {
                    self.next_cursor + 1
                };
                let ip = to_ip(addr_val);
                if !self.ip_to_domain.contains_key(&ip) {
                    chosen = Some(ip);
                    break;
                }
            }
            match chosen {
                Some(ip) => ip,
                None => {
                    let (_, recycled_ip) = self.domain_to_ip.pop_lru()?;
                    self.ip_to_domain.remove(&recycled_ip);
                    recycled_ip
                }
            }
        };

        let owned = domain.to_string();
        if let Some((old_dom, old_ip)) = self.domain_to_ip.push(owned.clone(), candidate_ip)
            && old_dom != owned
        {
            self.ip_to_domain.remove(&old_ip);
        }
        self.ip_to_domain.insert(candidate_ip, owned);
        Some(candidate_ip)
    }

    fn insert_exact(&mut self, domain: String, ip: Ip) {
        if let Some(prev_domain) = self.ip_to_domain.remove(&ip) {
            self.domain_to_ip.pop(&prev_domain);
        }
        if let Some(prev_ip) = self.domain_to_ip.pop(&domain) {
            self.ip_to_domain.remove(&prev_ip);
        }
        if let Some((_, evicted_ip)) = self.domain_to_ip.push(domain.clone(), ip) {
            self.ip_to_domain.remove(&evicted_ip);
        }
        self.ip_to_domain.insert(ip, domain);
    }

    fn lookup_domain(&mut self, ip: &Ip) -> Option<String> {
        let domain = self.ip_to_domain.get(ip)?.clone();
        // Refresh LRU recency.
        let _ = self.domain_to_ip.get(&domain);
        Some(domain)
    }
}

/// Thread-safe Fake-IP pool allocating IPv4 and optional IPv6 synthetic addresses.
pub struct FakeIpPool {
    enabled: bool,
    ipv4_cidr: Ipv4Net,
    ipv6_cidr: Option<Ipv6Net>,
    pool_size: usize,
    v4_range: (u128, u128),
    v6_range: Option<(u128, u128)>,
    skip_domains: RwLock<Vec<String>>,
    v4_state: Mutex<Option<PoolState<Ipv4Addr>>>,
    v6_state: Mutex<Option<PoolState<Ipv6Addr>>>,
}

impl FakeIpPool {
    /// Constructs a new pool from [`FakeIpConfig`].
    ///
    /// When `config.enabled` is `false`, internal LRU maps are left unallocated so
    /// disabled configs incur zero pre-allocation overhead.
    pub fn new(config: &FakeIpConfig) -> Result<Self> {
        let net_v4 = u32::from(config.ipv4_cidr.network());
        let bcast_v4 = u32::from(config.ipv4_cidr.broadcast());
        // Skip `.0` network, `.1` gateway, and broadcast address.
        let v4_start = u128::from(net_v4.saturating_add(2));
        let v4_end = u128::from(bcast_v4.saturating_sub(1));
        if v4_start > v4_end {
            return Err(NebulaError::Config(format!(
                "Fake-IP IPv4 CIDR {} is too small",
                config.ipv4_cidr
            )));
        }

        let v6_range = if let Some(cidr) = config.ipv6_cidr {
            let net_v6 = u128::from(cidr.network());
            let bcast_v6 = u128::from(cidr.broadcast());
            let v6_start = net_v6.saturating_add(2);
            let v6_end = bcast_v6;
            if v6_start > v6_end {
                return Err(NebulaError::Config(format!(
                    "Fake-IP IPv6 CIDR {cidr} is too small"
                )));
            }
            Some((v6_start, v6_end))
        } else {
            None
        };

        let pool_size = config.pool_size.max(1);
        let (v4_pool, v6_pool) = if config.enabled {
            (
                Some(PoolState::new(v4_start, v4_end, pool_size)),
                v6_range.map(|(s, e)| PoolState::new(s, e, pool_size)),
            )
        } else {
            (None, None)
        };

        Ok(Self {
            enabled: config.enabled,
            ipv4_cidr: config.ipv4_cidr,
            ipv6_cidr: config.ipv6_cidr,
            pool_size,
            v4_range: (v4_start, v4_end),
            v6_range,
            skip_domains: RwLock::new(
                config
                    .skip_domains
                    .iter()
                    .map(|s| normalize_domain(s))
                    .collect(),
            ),
            v4_state: Mutex::new(v4_pool),
            v6_state: Mutex::new(v6_pool),
        })
    }

    /// Returns `true` if this active pool can be safely reused across a hot-reload for `cfg`.
    pub fn is_compatible(&self, cfg: &FakeIpConfig) -> bool {
        self.enabled
            && cfg.enabled
            && self.ipv4_cidr == cfg.ipv4_cidr
            && self.ipv6_cidr == cfg.ipv6_cidr
            && self.pool_size == cfg.pool_size.max(1)
    }

    /// Updates skip-domain patterns in place so mappings stay intact when reusing a pool.
    pub fn update_skip_domains(&self, skip_domains: &[String]) {
        *self.skip_domains.write() = skip_domains.iter().map(|s| normalize_domain(s)).collect();
    }

    /// Returns the currently allocated IPv4 LRU capacity (0 when disabled/unallocated).
    pub fn v4_allocated_capacity(&self) -> usize {
        self.v4_state
            .lock()
            .as_ref()
            .map_or(0, |s| s.domain_to_ip.cap().get())
    }

    /// Returns `true` if Fake-IP allocation is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns `true` if `domain` matches a skip pattern and must receive real DNS answers.
    pub fn should_skip(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        let skip = self.skip_domains.read();
        skip.iter().any(|pat| {
            if let Some(suffix) = pat.strip_prefix("*.") {
                norm == suffix || norm.ends_with(&format!(".{suffix}"))
            } else if let Some(suffix) = pat.strip_prefix('.') {
                norm == suffix || norm.ends_with(&format!(".{suffix}"))
            } else {
                norm == *pat
            }
        })
    }

    /// Allocates or retrieves a synthetic IPv4 address for `domain`.
    pub fn allocate_v4(&self, domain: &str) -> Option<Ipv4Addr> {
        let norm = normalize_domain(domain);
        if norm.is_empty() || self.should_skip(&norm) {
            return None;
        }
        self.allocate_v4_unchecked(&norm)
    }

    /// Allocates or retrieves a synthetic IPv4 address without checking the pool's
    /// skip-domain list (used when a resolver snapshot owns immutable `skip_domains`).
    pub fn allocate_v4_unchecked(&self, domain: &str) -> Option<Ipv4Addr> {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return None;
        }
        let mut guard = self.v4_state.lock();
        let state = guard.get_or_insert_with(|| {
            PoolState::new(self.v4_range.0, self.v4_range.1, self.pool_size)
        });
        state.allocate(&norm, |val| Ipv4Addr::from(val as u32))
    }

    /// Allocates or retrieves a synthetic IPv6 address for `domain`.
    pub fn allocate_v6(&self, domain: &str) -> Option<Ipv6Addr> {
        let norm = normalize_domain(domain);
        if norm.is_empty() || self.should_skip(&norm) {
            return None;
        }
        self.allocate_v6_unchecked(&norm)
    }

    /// Allocates or retrieves a synthetic IPv6 address without checking the pool's
    /// skip-domain list (used when a resolver snapshot owns immutable `skip_domains`).
    pub fn allocate_v6_unchecked(&self, domain: &str) -> Option<Ipv6Addr> {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return None;
        }
        let (v6_start, v6_end) = self.v6_range?;
        let mut guard = self.v6_state.lock();
        let state = guard.get_or_insert_with(|| PoolState::new(v6_start, v6_end, self.pool_size));
        state.allocate(&norm, Ipv6Addr::from)
    }

    /// Looks up the original domain mapped to `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => {
                if !self.ipv4_cidr.contains(&v4) {
                    return None;
                }
                self.v4_state.lock().as_mut()?.lookup_domain(&v4)
            }
            IpAddr::V6(v6) => {
                let cidr = self.ipv6_cidr?;
                if !cidr.contains(&v6) {
                    return None;
                }
                self.v6_state.lock().as_mut()?.lookup_domain(&v6)
            }
        }
    }

    /// Returns `true` if `ip` falls inside the configured Fake-IP IPv4 or IPv6 CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.ipv4_cidr.contains(&v4),
            IpAddr::V6(v6) => self.ipv6_cidr.is_some_and(|c| c.contains(&v6)),
        }
    }

    /// Clears all allocated Fake-IP mappings and resets allocation cursors.
    pub fn clear(&self) {
        if let Some(s) = self.v4_state.lock().as_mut() {
            s.domain_to_ip.clear();
            s.ip_to_domain.clear();
            s.next_cursor = s.start;
        }
        if let Some(s) = self.v6_state.lock().as_mut() {
            s.domain_to_ip.clear();
            s.ip_to_domain.clear();
            s.next_cursor = s.start;
        }
    }

    /// Atomically persists current mappings as JSON via temporary file and rename.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let v4: Vec<(String, Ipv4Addr)> = self
            .v4_state
            .lock()
            .as_ref()
            .map(|s| {
                s.domain_to_ip
                    .iter()
                    .map(|(k, v)| (k.clone(), *v))
                    .collect()
            })
            .unwrap_or_default();
        let v6: Vec<(String, Ipv6Addr)> = self
            .v6_state
            .lock()
            .as_ref()
            .map(|s| {
                s.domain_to_ip
                    .iter()
                    .map(|(k, v)| (k.clone(), *v))
                    .collect()
            })
            .unwrap_or_default();

        let payload = serde_json::to_vec(&PersistedFakeIp { v4, v6 })
            .map_err(|e| NebulaError::Dns(format!("failed to serialize fake-ip cache: {e}")))?;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, payload)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Loads persisted mappings from JSON, returning the number of restored records.
    pub fn load_from_file(&self, path: &Path) -> Result<usize> {
        let raw = std::fs::read(path)?;
        let data: PersistedFakeIp = serde_json::from_slice(&raw)
            .map_err(|e| NebulaError::Dns(format!("failed to parse fake-ip cache: {e}")))?;
        let mut restored = 0usize;

        if !data.v4.is_empty() {
            let mut guard = self.v4_state.lock();
            let state = guard.get_or_insert_with(|| {
                PoolState::new(self.v4_range.0, self.v4_range.1, self.pool_size)
            });
            for (domain, ip) in data.v4 {
                if self.ipv4_cidr.contains(&ip) {
                    state.insert_exact(normalize_domain(&domain), ip);
                    restored += 1;
                }
            }
        }
        if let Some(cidr) = self.ipv6_cidr
            && !data.v6.is_empty()
        {
            let mut guard = self.v6_state.lock();
            if let Some(state) = guard.as_mut() {
                for (domain, ip) in data.v6 {
                    if cidr.contains(&ip) {
                        state.insert_exact(normalize_domain(&domain), ip);
                        restored += 1;
                    }
                }
            }
        }
        Ok(restored)
    }
}
