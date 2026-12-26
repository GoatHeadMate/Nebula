//! Policy-aware DNS resolver engine with caching, deduplicated SWR, Singleflight coalescing,
//! fallback filtering, and immutable-snapshot Fake-IP skip rules.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, OnceLock, Weak};

use async_trait::async_trait;
use futures::future::select_all;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use ipnet::IpNet;
use nebula_config::{DnsConfig, DnsPolicyRule};
use nebula_core::{
    DnsResolver, NebulaError, ResolveStrategy, Result, normalize_domain, normalize_domain_cow,
};
use parking_lot::{Mutex, RwLock};
use rustls::RootCertStore;
use tokio::sync::Notify;

use crate::cache::{CacheLookup, DnsCache};
use crate::fakeip::FakeIpPool;
use crate::upstream::{
    DnsUpstream, OutboundLookupFn, OutboundLookupSlot, build_upstream_with_dialer,
};

/// Callback returning the uppercased ISO country code (e.g., `"CN"`) for an IP address.
pub type GeoIpLookupFn = Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

type InflightResult = std::result::Result<(Arc<[IpAddr]>, u32), String>;

struct InflightSlot {
    notify: Notify,
    result: Mutex<Option<InflightResult>>,
}

impl InflightSlot {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            result: Mutex::new(None),
        }
    }

    fn complete(&self, res: InflightResult) {
        *self.result.lock() = Some(res);
        self.notify.notify_waiters();
    }
}

struct InflightGuard<'a> {
    map: &'a Mutex<HashMap<(String, u16), Arc<InflightSlot>>>,
    key: (String, u16),
    slot: Arc<InflightSlot>,
    completed: bool,
}

impl<'a> InflightGuard<'a> {
    fn finish(mut self, res: InflightResult) {
        self.completed = true;
        self.map.lock().remove(&self.key);
        self.slot.complete(res);
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.map.lock().remove(&self.key);
            self.slot
                .complete(Err("DNS singleflight leader cancelled".to_string()));
        }
    }
}

/// Full async DNS resolver implementing [`nebula_core::DnsResolver`].
pub struct NebulaDnsResolver {
    strategy: ResolveStrategy,
    ipv6_enabled: bool,
    hosts: HashMap<String, Vec<IpAddr>>,
    upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
    default_upstreams: Vec<String>,
    fallback_upstreams: Vec<String>,
    fallback_geoip_countries: Vec<String>,
    fallback_ip_cidrs: Vec<IpNet>,
    fallback_domains: Vec<String>,
    geoip_lookup: Option<GeoIpLookupFn>,
    outbound_slot: OutboundLookupSlot,
    policies: Vec<DnsPolicyRule>,
    cache: Arc<DnsCache>,
    fake_ip: Arc<FakeIpPool>,
    /// Snapshot-local Fake-IP skip patterns so hot-reload never mutates a live resolver.
    fake_ip_skip_domains: Vec<String>,
    fake_ip_persistence_path: Option<PathBuf>,
    inflight: Mutex<HashMap<(String, u16), Arc<InflightSlot>>>,
    self_weak: OnceLock<Weak<Self>>,
}

impl NebulaDnsResolver {
    /// Builds a resolver from [`DnsConfig`], optionally supplying custom TLS roots for testing.
    pub fn from_config(
        config: &DnsConfig,
        custom_roots: Option<RootCertStore>,
    ) -> Result<Arc<Self>> {
        Self::from_config_with_options(config, custom_roots, None, true)
    }

    /// Builds a resolver with optional GeoIP fallback lookup and IPv6 toggle.
    pub fn from_config_with_options(
        config: &DnsConfig,
        custom_roots: Option<RootCertStore>,
        geoip_lookup: Option<GeoIpLookupFn>,
        ipv6_enabled: bool,
    ) -> Result<Arc<Self>> {
        Self::from_config_full(config, custom_roots, geoip_lookup, ipv6_enabled, None)
    }

    /// Builds a resolver optionally reusing a compatible [`FakeIpPool`] across hot-reload.
    pub fn from_config_full(
        config: &DnsConfig,
        custom_roots: Option<RootCertStore>,
        geoip_lookup: Option<GeoIpLookupFn>,
        ipv6_enabled: bool,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
    ) -> Result<Arc<Self>> {
        Self::from_config_with_shared(
            config,
            custom_roots,
            geoip_lookup,
            ipv6_enabled,
            reusable_fake_ip,
            None,
        )
    }

    /// Builds a resolver optionally reusing a compatible [`FakeIpPool`] and [`DnsCache`]
    /// without mutating any previous resolver instance.
    pub fn from_config_with_shared(
        config: &DnsConfig,
        custom_roots: Option<RootCertStore>,
        geoip_lookup: Option<GeoIpLookupFn>,
        ipv6_enabled: bool,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
        reusable_cache: Option<Arc<DnsCache>>,
    ) -> Result<Arc<Self>> {
        let outbound_slot: OutboundLookupSlot = Arc::new(RwLock::new(None));
        let mut upstreams = HashMap::new();
        for u in &config.upstreams {
            let built =
                build_upstream_with_dialer(u, custom_roots.clone(), Arc::clone(&outbound_slot))?;
            upstreams.insert(u.tag.clone(), built);
        }
        Self::with_upstreams_shared(
            config,
            upstreams,
            geoip_lookup,
            outbound_slot,
            ipv6_enabled,
            reusable_fake_ip,
            reusable_cache,
        )
    }

    /// Builds a resolver with explicitly injected upstream implementations.
    pub fn with_upstreams(
        config: &DnsConfig,
        upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
    ) -> Result<Arc<Self>> {
        Self::with_upstreams_full(config, upstreams, None, Arc::new(RwLock::new(None)), true)
    }

    /// Builds a resolver with injected upstreams, GeoIP callback, outbound slot, and IPv6 toggle.
    pub fn with_upstreams_full(
        config: &DnsConfig,
        upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
        geoip_lookup: Option<GeoIpLookupFn>,
        outbound_slot: OutboundLookupSlot,
        ipv6_enabled: bool,
    ) -> Result<Arc<Self>> {
        Self::with_upstreams_and_fake_ip(
            config,
            upstreams,
            geoip_lookup,
            outbound_slot,
            ipv6_enabled,
            None,
        )
    }

    /// Builds a resolver with injected upstreams and an optional reusable [`FakeIpPool`].
    pub fn with_upstreams_and_fake_ip(
        config: &DnsConfig,
        upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
        geoip_lookup: Option<GeoIpLookupFn>,
        outbound_slot: OutboundLookupSlot,
        ipv6_enabled: bool,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
    ) -> Result<Arc<Self>> {
        Self::with_upstreams_shared(
            config,
            upstreams,
            geoip_lookup,
            outbound_slot,
            ipv6_enabled,
            reusable_fake_ip,
            None,
        )
    }

    /// Builds a resolver with injected upstreams and optional reusable [`FakeIpPool`] / [`DnsCache`].
    ///
    /// Never mutates `reusable_fake_ip`'s skip list: each resolver keeps its own immutable
    /// `fake_ip_skip_domains` snapshot so a failed reload cannot affect live traffic.
    pub fn with_upstreams_shared(
        config: &DnsConfig,
        upstreams: HashMap<String, Arc<dyn DnsUpstream>>,
        geoip_lookup: Option<GeoIpLookupFn>,
        outbound_slot: OutboundLookupSlot,
        ipv6_enabled: bool,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
        reusable_cache: Option<Arc<DnsCache>>,
    ) -> Result<Arc<Self>> {
        let fake_ip = if let Some(existing) = reusable_fake_ip
            && existing.is_compatible(&config.fake_ip)
        {
            existing
        } else {
            let pool = Arc::new(FakeIpPool::new(&config.fake_ip)?);
            if config.fake_ip.enabled
                && let Some(path) = &config.fake_ip.persistence_path
                && path.exists()
            {
                let _ = pool.load_from_file(path);
            }
            pool
        };

        let fake_ip_skip_domains = config
            .fake_ip
            .skip_domains
            .iter()
            .map(|s| normalize_domain(s))
            .collect();

        let hosts = config
            .hosts
            .iter()
            .map(|(k, v)| (normalize_domain(k), v.clone()))
            .collect();

        let (fallback_geoip_countries, fallback_ip_cidrs, fallback_domains) =
            match &config.fallback_filter {
                Some(filter) => (
                    filter
                        .geoip_countries
                        .iter()
                        .map(|c| c.trim().to_ascii_uppercase())
                        .collect(),
                    filter.ip_cidrs.clone(),
                    filter.domains.iter().map(|d| normalize_domain(d)).collect(),
                ),
                None => (Vec::new(), Vec::new(), Vec::new()),
            };

        let default_upstreams = if !config.default_upstreams.is_empty() {
            config.default_upstreams.clone()
        } else {
            upstreams.keys().cloned().collect()
        };

        let cache = reusable_cache.unwrap_or_else(|| {
            Arc::new(DnsCache::new(
                config.cache_size,
                config.min_ttl,
                config.max_ttl,
                config.stale_while_revalidate_secs,
            ))
        });

        let resolver = Arc::new(Self {
            strategy: config.strategy,
            ipv6_enabled,
            hosts,
            upstreams,
            default_upstreams,
            fallback_upstreams: config.fallback_upstreams.clone(),
            fallback_geoip_countries,
            fallback_ip_cidrs,
            fallback_domains,
            geoip_lookup,
            outbound_slot,
            policies: config.policies.clone(),
            cache,
            fake_ip,
            fake_ip_skip_domains,
            fake_ip_persistence_path: config.fake_ip.persistence_path.clone(),
            inflight: Mutex::new(HashMap::new()),
            self_weak: OnceLock::new(),
        });
        let _ = resolver.self_weak.set(Arc::downgrade(&resolver));
        Ok(resolver)
    }

    /// Attaches an outbound/group lookup callback enabling `dialer_proxy` on DNS upstreams.
    ///
    /// Should only be called while constructing a new resolver snapshot before publishing it.
    pub fn attach_outbounds(&self, lookup: OutboundLookupFn) {
        *self.outbound_slot.write() = Some(lookup);
    }

    /// Returns `true` if `domain` is excluded from Fake-IP by this resolver snapshot.
    pub fn should_skip_fake_ip(&self, domain: &str) -> bool {
        let norm = normalize_domain_cow(domain);
        let norm_ref = norm.as_ref();
        self.fake_ip_skip_domains.iter().any(|pat| {
            if let Some(suffix) = pat.strip_prefix("*.") {
                domain_matches_suffix(norm_ref, suffix)
            } else if let Some(suffix) = pat.strip_prefix('.') {
                domain_matches_suffix(norm_ref, suffix)
            } else {
                norm_ref == pat
            }
        })
    }

    /// Returns whether IPv6 (`AAAA`) DNS resolution is enabled.
    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6_enabled
    }

    /// Returns the shared Fake-IP pool.
    pub fn fake_ip_pool(&self) -> Arc<FakeIpPool> {
        Arc::clone(&self.fake_ip)
    }

    /// Returns the shared DNS cache.
    pub fn cache(&self) -> Arc<DnsCache> {
        Arc::clone(&self.cache)
    }

    /// Flushes all cached DNS records.
    pub fn flush_cache(&self) {
        self.cache.flush();
    }

    /// Clears the Fake-IP pool and persists the cleared state if persistence is configured.
    pub fn flush_fake_ip(&self) {
        self.fake_ip.clear();
        let _ = self.save_fake_ip();
    }

    /// Persists the Fake-IP pool to disk if `fake_ip.persistence_path` is configured.
    pub fn save_fake_ip(&self) -> Result<()> {
        if let Some(path) = &self.fake_ip_persistence_path {
            self.fake_ip.save_to_file(path)?;
        }
        Ok(())
    }

    /// Looks up a static host override.
    pub fn lookup_host(&self, host: &str) -> Option<Vec<IpAddr>> {
        let norm = normalize_domain_cow(host);
        self.hosts.get(norm.as_ref()).cloned()
    }

    fn spawn_swr_refresh(&self, domain: String, rtype: RecordType) {
        let Some(this) = self.self_weak.get().and_then(Weak::upgrade) else {
            return;
        };
        let key = (domain.clone(), rtype.into());
        let mut inflight = self.inflight.lock();
        if inflight.contains_key(&key) {
            return;
        }
        let slot = Arc::new(InflightSlot::new());
        inflight.insert(key.clone(), Arc::clone(&slot));
        drop(inflight);

        tokio::spawn(async move {
            let guard = InflightGuard {
                map: &this.inflight,
                key,
                slot,
                completed: false,
            };
            let res = this
                .query_upstream_and_cache_with_ttl(&domain, rtype)
                .await
                .map_err(|e| e.to_string());
            guard.finish(res);
        });
    }

    async fn resolve_with_ttl_inner(
        &self,
        host: &str,
        rtype: RecordType,
    ) -> Result<(Arc<[IpAddr]>, u32)> {
        let norm = normalize_domain_cow(host);
        let norm_ref = norm.as_ref();
        if let Ok(ip) = norm_ref.parse::<IpAddr>() {
            return Ok((Arc::from([ip]), 60));
        }
        if let Some(ips) = self.hosts.get(norm_ref) {
            return Ok((Arc::from(filter_by_rtype(ips, rtype)), 60));
        }

        self.resolve_normalized(norm_ref, rtype).await
    }

    // Caller has already normalized the domain and checked literals and hosts.
    async fn resolve_normalized(
        &self,
        domain: &str,
        rtype: RecordType,
    ) -> Result<(Arc<[IpAddr]>, u32)> {
        let now = std::time::Instant::now();
        match self.cache.get_normalized_at(domain, rtype.into(), now) {
            CacheLookup::Hit(entry) => {
                let ttl = entry.remaining_ttl_at(now);
                Ok((entry.ips, ttl))
            }
            CacheLookup::Stale(entry) => {
                self.spawn_swr_refresh(domain.to_owned(), rtype);
                Ok((entry.ips, 1))
            }
            CacheLookup::Miss => self.query_singleflight(domain, rtype).await,
        }
    }

    /// Resolves records returning shared `(Arc<[IpAddr]>, ttl_secs)` with zero `Vec` cloning on cache hits.
    pub async fn resolve_record_shared(
        self: &Arc<Self>,
        host: &str,
        rtype: RecordType,
    ) -> Result<(Arc<[IpAddr]>, u32)> {
        self.resolve_with_ttl_inner(host, rtype).await
    }

    /// Resolves records returning `(ips, ttl_secs)` with real cached/upstream TTL,
    /// Singleflight coalescing on misses, and deduplicated SWR on stale entries.
    pub async fn resolve_record_with_ttl(
        self: &Arc<Self>,
        host: &str,
        rtype: RecordType,
    ) -> Result<(Vec<IpAddr>, u32)> {
        let (ips, ttl) = self.resolve_with_ttl_inner(host, rtype).await?;
        Ok((ips.to_vec(), ttl))
    }

    async fn resolve_record_type(
        self: &Arc<Self>,
        host: &str,
        rtype: RecordType,
    ) -> Result<Vec<IpAddr>> {
        Ok(self.resolve_with_ttl_inner(host, rtype).await?.0.to_vec())
    }

    async fn query_singleflight(
        &self,
        domain: &str,
        rtype: RecordType,
    ) -> Result<(Arc<[IpAddr]>, u32)> {
        let key = (domain.to_string(), rtype.into());
        let (slot, is_leader) = {
            let mut map = self.inflight.lock();
            if let Some(existing) = map.get(&key) {
                (Arc::clone(existing), false)
            } else {
                if map.len() >= 4096 {
                    return Err(NebulaError::Dns(
                        "too many concurrent inflight DNS queries".into(),
                    ));
                }
                let s = Arc::new(InflightSlot::new());
                map.insert(key.clone(), Arc::clone(&s));
                (s, true)
            }
        };

        if is_leader {
            let guard = InflightGuard {
                map: &self.inflight,
                key,
                slot,
                completed: false,
            };
            let res = self.query_upstream_and_cache_with_ttl(domain, rtype).await;
            let shared = res.as_ref().map(Clone::clone).map_err(|e| e.to_string());
            guard.finish(shared);
            return res;
        }

        loop {
            let notified = slot.notify.notified();
            if let Some(res) = slot.result.lock().clone() {
                return res.map_err(NebulaError::Dns);
            }
            notified.await;
        }
    }

    async fn query_upstream_and_cache_with_ttl(
        &self,
        domain: &str,
        rtype: RecordType,
    ) -> Result<(Arc<[IpAddr]>, u32)> {
        let query_bytes = build_query_wire(domain, rtype)?;
        let selected_tags = self.select_upstreams_for_domain(domain);
        let resp_bytes = self.race_upstreams(selected_tags, &query_bytes).await?;
        let (mut ips, mut ttl) = parse_ips_and_ttl(&resp_bytes, rtype)?;

        let geoip_triggers_fallback = if !self.fallback_geoip_countries.is_empty()
            && let Some(geo) = &self.geoip_lookup
        {
            ips.is_empty()
                || ips.iter().any(|ip| {
                    geo(*ip).is_none_or(|cc| !self.fallback_geoip_countries.contains(&cc))
                })
        } else {
            false
        };

        let should_fallback = !self.fallback_upstreams.is_empty()
            && (matches_any_pattern(domain, &self.fallback_domains)
                || ips
                    .iter()
                    .any(|ip| self.fallback_ip_cidrs.iter().any(|c| c.contains(ip)))
                || geoip_triggers_fallback);

        if should_fallback
            && let Ok(fb_bytes) = self
                .race_upstreams(&self.fallback_upstreams, &query_bytes)
                .await
            && let Ok((fb_ips, fb_ttl)) = parse_ips_and_ttl(&fb_bytes, rtype)
            && !fb_ips.is_empty()
        {
            ips = fb_ips;
            ttl = fb_ttl;
        }

        let shared: Arc<[IpAddr]> = Arc::from(ips);
        let cache_ttl = if shared.is_empty() {
            ttl.clamp(5, 60)
        } else {
            ttl
        };
        self.cache
            .insert(domain, rtype.into(), Arc::clone(&shared), cache_ttl);
        Ok((shared, cache_ttl.max(1)))
    }

    fn select_upstreams_for_domain(&self, domain: &str) -> &[String] {
        for policy in &self.policies {
            if matches_any_pattern(domain, &policy.domains) {
                return &policy.upstreams;
            }
        }
        &self.default_upstreams
    }

    async fn race_upstreams(&self, tags: &[String], query_wire: &[u8]) -> Result<Vec<u8>> {
        let mut futs = Vec::new();
        for tag in tags {
            if let Some(upstream) = self.upstreams.get(tag) {
                let u = Arc::clone(upstream);
                let q = query_wire.to_vec();
                futs.push(Box::pin(async move { u.exchange(&q).await }));
            }
        }
        if futs.is_empty() {
            return Err(NebulaError::Dns("no DNS upstreams configured".into()));
        }

        let mut last_err = NebulaError::Dns("all DNS upstreams failed".into());
        while !futs.is_empty() {
            let (res, _idx, remaining) = select_all(futs).await;
            futs = remaining;
            match res {
                Ok(bytes) => {
                    if let Ok(msg) = Message::from_vec(&bytes)
                        && msg.response_code() != ResponseCode::ServFail
                    {
                        return Ok(bytes);
                    }
                    last_err = NebulaError::Dns("upstream returned SERVFAIL".into());
                }
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

#[async_trait]
impl DnsResolver for NebulaDnsResolver {
    async fn resolve_ips(&self, host: &str, strategy: ResolveStrategy) -> Result<Vec<IpAddr>> {
        let mut effective = match strategy {
            ResolveStrategy::PreferIpv4 => self.strategy,
            other => other,
        };
        if !self.ipv6_enabled {
            effective = ResolveStrategy::Ipv4Only;
        }
        let norm = normalize_domain_cow(host);
        let norm_ref = norm.as_ref();
        if let Ok(ip) = norm_ref.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if let Some(ips) = self.hosts.get(norm_ref) {
            return Ok(apply_strategy(ips.clone(), effective));
        }

        // Collect directly from shared DNS records into the single result
        // allocation. Family order is known without sorting the combined list.
        let (a, aaaa) = match effective {
            ResolveStrategy::Ipv4Only => (
                Some(self.resolve_normalized(norm_ref, RecordType::A).await),
                None,
            ),
            ResolveStrategy::Ipv6Only => (
                None,
                Some(self.resolve_normalized(norm_ref, RecordType::AAAA).await),
            ),
            _ => {
                let (a, aaaa) = tokio::join!(
                    self.resolve_normalized(norm_ref, RecordType::A),
                    self.resolve_normalized(norm_ref, RecordType::AAAA)
                );
                (Some(a), Some(aaaa))
            }
        };
        let mut last_err = None;
        let mut records = |result: Option<Result<(Arc<[IpAddr]>, u32)>>| match result {
            Some(Ok((ips, _))) => Some(ips),
            Some(Err(e)) => {
                last_err = Some(e);
                None
            }
            None => None,
        };
        let v4 = records(a);
        let v6 = records(aaaa);
        let v4 = v4.as_deref().unwrap_or_default();
        let v6 = v6.as_deref().unwrap_or_default();
        let mut combined = Vec::with_capacity(v4.len() + v6.len());
        let v4s = v4.iter().copied().filter(IpAddr::is_ipv4);
        let v6s = v6.iter().copied().filter(IpAddr::is_ipv6);
        if matches!(effective, ResolveStrategy::PreferIpv6) {
            combined.extend(v6s.chain(v4s));
        } else {
            combined.extend(v4s.chain(v6s));
        }
        if combined.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                NebulaError::Dns(format!("no DNS records found for '{norm}'"))
            }));
        }
        Ok(combined)
    }

    async fn resolve_v4(&self, host: &str) -> Result<Vec<Ipv4Addr>> {
        let (ips, _) = self.resolve_with_ttl_inner(host, RecordType::A).await?;
        Ok(ips
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            })
            .collect())
    }

    async fn resolve_v6(&self, host: &str) -> Result<Vec<Ipv6Addr>> {
        if !self.ipv6_enabled {
            return Ok(Vec::new());
        }
        let (ips, _) = self.resolve_with_ttl_inner(host, RecordType::AAAA).await?;
        Ok(ips
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V6(v6) => Some(*v6),
                IpAddr::V4(_) => None,
            })
            .collect())
    }

    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String> {
        self.fake_ip.lookup(ip)
    }

    fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.fake_ip.contains(ip)
    }

    async fn exchange_raw(&self, query: &[u8]) -> Result<Vec<u8>> {
        let domain = Message::from_vec(query).ok().and_then(|m| {
            m.queries()
                .first()
                .map(|q| normalize_domain(&q.name().to_utf8()))
        });
        let tags = match domain.as_deref() {
            Some(d) => self.select_upstreams_for_domain(d),
            None => self.default_upstreams.as_slice(),
        };
        self.race_upstreams(tags, query).await
    }
}

/// Resolves a domain using an `Arc<NebulaDnsResolver>` enabling background SWR refreshes.
pub async fn resolve_with_swr(
    resolver: &Arc<NebulaDnsResolver>,
    host: &str,
    rtype: RecordType,
) -> Result<Vec<IpAddr>> {
    resolver.resolve_record_type(host, rtype).await
}

fn build_query_wire(domain: &str, rtype: RecordType) -> Result<Vec<u8>> {
    let fqdn = format!("{}.", domain.trim_end_matches('.'));
    let name = Name::from_str(&fqdn)
        .map_err(|e| NebulaError::Dns(format!("invalid domain '{domain}': {e}")))?;
    let mut msg = Message::new();
    msg.set_id(rand::random());
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, rtype));
    msg.to_vec()
        .map_err(|e| NebulaError::Dns(format!("failed to encode DNS query: {e}")))
}

fn parse_ips_and_ttl(resp_bytes: &[u8], rtype: RecordType) -> Result<(Vec<IpAddr>, u32)> {
    let msg = Message::from_vec(resp_bytes)
        .map_err(|e| NebulaError::Dns(format!("invalid DNS response wire format: {e}")))?;
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for ans in msg.answers() {
        let maybe_ip = match (rtype, ans.data()) {
            (RecordType::A, Some(RData::A(a))) => Some(IpAddr::V4(a.0)),
            (RecordType::AAAA, Some(RData::AAAA(aaaa))) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        };
        if let Some(ip) = maybe_ip {
            ips.push(ip);
            min_ttl = Some(min_ttl.map_or(ans.ttl(), |cur| cur.min(ans.ttl())));
        }
    }
    Ok((ips, min_ttl.unwrap_or(60)))
}

fn filter_by_rtype(ips: &[IpAddr], rtype: RecordType) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| match rtype {
            RecordType::A => ip.is_ipv4(),
            RecordType::AAAA => ip.is_ipv6(),
            _ => true,
        })
        .collect()
}

fn apply_strategy(mut ips: Vec<IpAddr>, strategy: ResolveStrategy) -> Vec<IpAddr> {
    match strategy {
        ResolveStrategy::PreferIpv4 => {
            ips.sort_by_key(|ip| if ip.is_ipv4() { 0 } else { 1 });
            ips
        }
        ResolveStrategy::PreferIpv6 => {
            ips.sort_by_key(|ip| if ip.is_ipv6() { 0 } else { 1 });
            ips
        }
        ResolveStrategy::Ipv4Only => ips.into_iter().filter(IpAddr::is_ipv4).collect(),
        ResolveStrategy::Ipv6Only => ips.into_iter().filter(IpAddr::is_ipv6).collect(),
        ResolveStrategy::DualStack => ips,
    }
}

#[inline]
fn domain_matches_suffix(norm: &str, suffix: &str) -> bool {
    if norm == suffix {
        return true;
    }
    norm.len() > suffix.len()
        && norm.ends_with(suffix)
        && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.'
}

fn matches_any_pattern(domain: &str, patterns: &[String]) -> bool {
    let norm = normalize_domain_cow(domain);
    let norm_ref = norm.as_ref();
    patterns.iter().any(|raw| {
        let pat = normalize_domain_cow(raw);
        let pat_ref = pat.as_ref();
        if let Some(suffix) = pat_ref.strip_prefix("*.") {
            domain_matches_suffix(norm_ref, suffix)
        } else if let Some(suffix) = pat_ref.strip_prefix('.') {
            domain_matches_suffix(norm_ref, suffix)
        } else {
            norm_ref == pat_ref
        }
    })
}
