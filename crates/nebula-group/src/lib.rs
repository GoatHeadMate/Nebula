//! Proxy selection, failover, URL-test, and load-balancing groups for Nebula.

#![forbid(unsafe_code)]

pub mod probe;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use nebula_config::{GroupConfig, GroupKind, LoadBalanceStrategy};
use nebula_core::{
    NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata, TargetAddr,
};
use parking_lot::RwLock;

pub use probe::{probe_outbound_http_delay, probe_outbound_http_delay_with_status};

/// Optional dashboard/probing metadata attached to every proxy group.
#[derive(Debug, Clone, Default)]
pub struct GroupMeta {
    /// Hide group in Clash UI dashboards.
    pub hidden: bool,
    /// Optional icon URL.
    pub icon: Option<String>,
    /// Optional health-check test URL.
    pub test_url: Option<String>,
    /// Optional Clash `expected-status` expression (e.g. `"204"`).
    pub expected_status: Option<String>,
    /// Disable UDP relay through this group.
    pub disable_udp: bool,
}

/// Extended outbound trait implemented by all proxy groups.
#[async_trait]
pub trait ProxyGroup: Outbound + Send + Sync {
    /// Strategy name (`selector`, `url_test`, `fallback`, `load_balance`).
    fn group_type(&self) -> &'static str;
    /// Ordered list of member tags.
    fn members(&self) -> Vec<String>;
    /// Currently selected active member tag, if any.
    fn selected(&self) -> Option<String>;
    /// Manually selects a member (selector) or pins a `fixed` override (url_test / fallback).
    fn select(&self, member: &str) -> Result<()>;
    /// Clears any manual `fixed` override on automatic groups (`DELETE /proxies/{name}`).
    fn unfix(&self) -> Result<()> {
        Ok(())
    }
    /// Returns the currently pinned `fixed` member, if any.
    fn fixed(&self) -> Option<String> {
        None
    }
    /// Returns optional Clash UI / probing metadata.
    fn group_meta(&self) -> GroupMeta {
        GroupMeta::default()
    }
    /// Concurrently health-checks all members and updates cached latency state.
    async fn test_all(&self, url: Option<&str>, timeout: Duration) -> HashMap<String, Option<u64>>;
    /// Returns the most recently observed per-member latency measurements.
    fn last_delays(&self) -> HashMap<String, Option<u64>>;
    /// Returns the configured background probe interval in seconds, if automatic probing is enabled.
    fn interval_secs(&self) -> Option<u64> {
        None
    }
    /// Returns the currently active member tag and outbound (used to build full `outbound_chain`).
    fn active_member_outbound(&self) -> Option<(String, Arc<dyn Outbound>)> {
        None
    }
    /// Returns the currently active member tag without cloning its `Arc<dyn Outbound>`.
    fn active_member_tag(&self) -> Option<String> {
        self.active_member_outbound().map(|(tag, _)| tag)
    }
}

struct MemberEntry {
    tag: String,
    outbound: Arc<dyn Outbound>,
}

/// Manually controlled proxy selector group.
pub struct SelectorGroup {
    tag: String,
    members: Vec<MemberEntry>,
    selected: RwLock<String>,
    delays: RwLock<HashMap<String, Option<u64>>>,
    meta: RwLock<GroupMeta>,
}

impl SelectorGroup {
    /// Creates a new selector group.
    pub fn new(
        tag: String,
        members: Vec<(String, Arc<dyn Outbound>)>,
        default: Option<String>,
    ) -> Self {
        let entries: Vec<MemberEntry> = members
            .into_iter()
            .map(|(tag, outbound)| MemberEntry { tag, outbound })
            .collect();
        let initial = default
            .filter(|d| entries.iter().any(|m| &m.tag == d))
            .or_else(|| entries.first().map(|m| m.tag.clone()))
            .unwrap_or_default();
        Self {
            tag,
            members: entries,
            selected: RwLock::new(initial),
            delays: RwLock::new(HashMap::new()),
            meta: RwLock::new(GroupMeta::default()),
        }
    }

    /// Sets dashboard/probing metadata for this group.
    pub fn set_meta(&self, meta: GroupMeta) {
        *self.meta.write() = meta;
    }

    fn current_outbound(&self) -> Result<Arc<dyn Outbound>> {
        let active = self.selected.read().clone();
        self.members
            .iter()
            .find(|m| m.tag == active)
            .or_else(|| self.members.first())
            .map(|m| Arc::clone(&m.outbound))
            .ok_or_else(|| {
                NebulaError::Route(format!("selector group '{}' has no members", self.tag))
            })
    }
}

#[async_trait]
impl Outbound for SelectorGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "selector"
    }

    fn supports_udp(&self) -> bool {
        !self.meta.read().disable_udp && self.current_outbound().is_ok_and(|o| o.supports_udp())
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.current_outbound()?.dial_tcp(dst, meta).await
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        self.current_outbound()?.dial_udp(dst, meta).await
    }
}

#[async_trait]
impl ProxyGroup for SelectorGroup {
    fn group_type(&self) -> &'static str {
        "selector"
    }

    fn members(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag.clone()).collect()
    }

    fn selected(&self) -> Option<String> {
        let s = self.selected.read().clone();
        (!s.is_empty()).then_some(s)
    }

    fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m.tag == member) {
            return Err(NebulaError::Validation(format!(
                "group '{}' does not contain member '{member}'",
                self.tag
            )));
        }
        *self.selected.write() = member.to_string();
        Ok(())
    }

    fn group_meta(&self) -> GroupMeta {
        self.meta.read().clone()
    }

    async fn test_all(&self, url: Option<&str>, timeout: Duration) -> HashMap<String, Option<u64>> {
        let meta = self.meta.read().clone();
        let target_url = url
            .or(meta.test_url.as_deref())
            .unwrap_or("https://www.gstatic.com/generate_204");
        let results = run_member_probes(
            &self.members,
            target_url,
            timeout,
            meta.expected_status.as_deref(),
        )
        .await;
        *self.delays.write() = results.clone();
        results
    }

    fn last_delays(&self) -> HashMap<String, Option<u64>> {
        self.delays.read().clone()
    }

    fn active_member_outbound(&self) -> Option<(String, Arc<dyn Outbound>)> {
        let active = self.selected.read().clone();
        self.members
            .iter()
            .find(|m| m.tag == active)
            .or_else(|| self.members.first())
            .map(|m| (m.tag.clone(), Arc::clone(&m.outbound)))
    }

    fn active_member_tag(&self) -> Option<String> {
        let active = self.selected.read().clone();
        if self.members.iter().any(|m| m.tag == active) {
            Some(active)
        } else {
            self.members.first().map(|m| m.tag.clone())
        }
    }
}

/// Automatically selects the lowest-latency healthy member honoring hysteresis tolerance.
pub struct UrlTestGroup {
    tag: String,
    members: Vec<MemberEntry>,
    url: String,
    interval_secs: u64,
    tolerance_ms: u64,
    selected: RwLock<String>,
    fixed: RwLock<Option<String>>,
    delays: RwLock<HashMap<String, Option<u64>>>,
    meta: RwLock<GroupMeta>,
}

impl UrlTestGroup {
    /// Creates a new URL-test group.
    pub fn new(
        tag: String,
        members: Vec<(String, Arc<dyn Outbound>)>,
        url: String,
        tolerance_ms: u64,
    ) -> Self {
        Self::with_interval(tag, members, url, 0, tolerance_ms)
    }

    /// Creates a new URL-test group with a periodic probe interval in seconds.
    pub fn with_interval(
        tag: String,
        members: Vec<(String, Arc<dyn Outbound>)>,
        url: String,
        interval_secs: u64,
        tolerance_ms: u64,
    ) -> Self {
        let entries: Vec<MemberEntry> = members
            .into_iter()
            .map(|(tag, outbound)| MemberEntry { tag, outbound })
            .collect();
        let initial = entries.first().map(|m| m.tag.clone()).unwrap_or_default();
        Self {
            tag,
            members: entries,
            url,
            interval_secs,
            tolerance_ms,
            selected: RwLock::new(initial),
            fixed: RwLock::new(None),
            delays: RwLock::new(HashMap::new()),
            meta: RwLock::new(GroupMeta::default()),
        }
    }

    /// Sets dashboard/probing metadata for this group.
    pub fn set_meta(&self, meta: GroupMeta) {
        *self.meta.write() = meta;
    }

    fn current_outbound(&self) -> Result<Arc<dyn Outbound>> {
        let active = self
            .fixed
            .read()
            .clone()
            .unwrap_or_else(|| self.selected.read().clone());
        self.members
            .iter()
            .find(|m| m.tag == active)
            .or_else(|| self.members.first())
            .map(|m| Arc::clone(&m.outbound))
            .ok_or_else(|| {
                NebulaError::Route(format!("url_test group '{}' has no members", self.tag))
            })
    }

    /// Updates latency state from external probe results (also used by deterministic tests).
    pub fn apply_delays(&self, results: HashMap<String, Option<u64>>) {
        let best = results
            .iter()
            .filter_map(|(tag, d)| d.map(|ms| (tag, ms)))
            .min_by_key(|(_, ms)| *ms);

        if let Some((best_tag, best_ms)) = best {
            let is_initial = self.delays.read().is_empty();
            let mut cur = self.selected.write();
            let cur_ms = results.get(cur.as_str()).copied().flatten();
            let should_switch = if is_initial {
                true
            } else {
                match cur_ms {
                    None => true,
                    Some(ms) => best_ms.saturating_add(self.tolerance_ms) < ms,
                }
            };
            if should_switch {
                *cur = best_tag.clone();
            }
        }
        *self.delays.write() = results;
    }
}

#[async_trait]
impl Outbound for UrlTestGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "url_test"
    }

    fn supports_udp(&self) -> bool {
        !self.meta.read().disable_udp && self.current_outbound().is_ok_and(|o| o.supports_udp())
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.current_outbound()?.dial_tcp(dst, meta).await
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        self.current_outbound()?.dial_udp(dst, meta).await
    }
}

#[async_trait]
impl ProxyGroup for UrlTestGroup {
    fn group_type(&self) -> &'static str {
        "url_test"
    }

    fn members(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag.clone()).collect()
    }

    fn selected(&self) -> Option<String> {
        if let Some(f) = self.fixed.read().clone() {
            return Some(f);
        }
        let s = self.selected.read().clone();
        (!s.is_empty()).then_some(s)
    }

    fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m.tag == member) {
            return Err(NebulaError::Validation(format!(
                "group '{}' does not contain member '{member}'",
                self.tag
            )));
        }
        *self.fixed.write() = Some(member.to_string());
        Ok(())
    }

    fn unfix(&self) -> Result<()> {
        *self.fixed.write() = None;
        Ok(())
    }

    fn fixed(&self) -> Option<String> {
        self.fixed.read().clone()
    }

    fn group_meta(&self) -> GroupMeta {
        let mut m = self.meta.read().clone();
        if m.test_url.is_none() {
            m.test_url = Some(self.url.clone());
        }
        m
    }

    async fn test_all(&self, url: Option<&str>, timeout: Duration) -> HashMap<String, Option<u64>> {
        let meta = self.meta.read().clone();
        let results = run_member_probes(
            &self.members,
            url.unwrap_or(&self.url),
            timeout,
            meta.expected_status.as_deref(),
        )
        .await;
        self.apply_delays(results.clone());
        results
    }

    fn last_delays(&self) -> HashMap<String, Option<u64>> {
        self.delays.read().clone()
    }

    fn interval_secs(&self) -> Option<u64> {
        (self.interval_secs > 0).then_some(self.interval_secs)
    }

    fn active_member_outbound(&self) -> Option<(String, Arc<dyn Outbound>)> {
        let active = self.selected.read().clone();
        self.members
            .iter()
            .find(|m| m.tag == active)
            .or_else(|| self.members.first())
            .map(|m| (m.tag.clone(), Arc::clone(&m.outbound)))
    }

    fn active_member_tag(&self) -> Option<String> {
        let active = self.selected.read().clone();
        if self.members.iter().any(|m| m.tag == active) {
            Some(active)
        } else {
            self.members.first().map(|m| m.tag.clone())
        }
    }
}

/// Picks the first healthy member in configured order.
pub struct FallbackGroup {
    tag: String,
    members: Vec<MemberEntry>,
    url: String,
    interval_secs: u64,
    selected: RwLock<String>,
    fixed: RwLock<Option<String>>,
    delays: RwLock<HashMap<String, Option<u64>>>,
    meta: RwLock<GroupMeta>,
}

impl FallbackGroup {
    /// Creates a new fallback group.
    pub fn new(tag: String, members: Vec<(String, Arc<dyn Outbound>)>, url: String) -> Self {
        Self::with_interval(tag, members, url, 0)
    }

    /// Creates a new fallback group with a periodic probe interval in seconds.
    pub fn with_interval(
        tag: String,
        members: Vec<(String, Arc<dyn Outbound>)>,
        url: String,
        interval_secs: u64,
    ) -> Self {
        let entries: Vec<MemberEntry> = members
            .into_iter()
            .map(|(tag, outbound)| MemberEntry { tag, outbound })
            .collect();
        let initial = entries.first().map(|m| m.tag.clone()).unwrap_or_default();
        Self {
            tag,
            members: entries,
            url,
            interval_secs,
            selected: RwLock::new(initial),
            fixed: RwLock::new(None),
            delays: RwLock::new(HashMap::new()),
            meta: RwLock::new(GroupMeta::default()),
        }
    }

    /// Sets dashboard/probing metadata for this group.
    pub fn set_meta(&self, meta: GroupMeta) {
        *self.meta.write() = meta;
    }

    /// Updates health state and picks the first healthy member.
    pub fn apply_delays(&self, results: HashMap<String, Option<u64>>) {
        for member in &self.members {
            if results.get(&member.tag).copied().flatten().is_some() {
                *self.selected.write() = member.tag.clone();
                break;
            }
        }
        *self.delays.write() = results;
    }

    fn current_outbound(&self) -> Result<Arc<dyn Outbound>> {
        let active = self
            .fixed
            .read()
            .clone()
            .unwrap_or_else(|| self.selected.read().clone());
        self.members
            .iter()
            .find(|m| m.tag == active)
            .or_else(|| self.members.first())
            .map(|m| Arc::clone(&m.outbound))
            .ok_or_else(|| {
                NebulaError::Route(format!("fallback group '{}' has no members", self.tag))
            })
    }
}

#[async_trait]
impl Outbound for FallbackGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "fallback"
    }

    fn supports_udp(&self) -> bool {
        !self.meta.read().disable_udp && self.current_outbound().is_ok_and(|o| o.supports_udp())
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.current_outbound()?.dial_tcp(dst, meta).await
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        self.current_outbound()?.dial_udp(dst, meta).await
    }
}

#[async_trait]
impl ProxyGroup for FallbackGroup {
    fn group_type(&self) -> &'static str {
        "fallback"
    }

    fn members(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag.clone()).collect()
    }

    fn selected(&self) -> Option<String> {
        if let Some(f) = self.fixed.read().clone() {
            return Some(f);
        }
        let s = self.selected.read().clone();
        (!s.is_empty()).then_some(s)
    }

    fn select(&self, member: &str) -> Result<()> {
        if !self.members.iter().any(|m| m.tag == member) {
            return Err(NebulaError::Validation(format!(
                "group '{}' does not contain member '{member}'",
                self.tag
            )));
        }
        *self.fixed.write() = Some(member.to_string());
        Ok(())
    }

    fn unfix(&self) -> Result<()> {
        *self.fixed.write() = None;
        Ok(())
    }

    fn fixed(&self) -> Option<String> {
        self.fixed.read().clone()
    }

    fn group_meta(&self) -> GroupMeta {
        let mut m = self.meta.read().clone();
        if m.test_url.is_none() {
            m.test_url = Some(self.url.clone());
        }
        m
    }

    async fn test_all(&self, url: Option<&str>, timeout: Duration) -> HashMap<String, Option<u64>> {
        let meta = self.meta.read().clone();
        let results = run_member_probes(
            &self.members,
            url.unwrap_or(&self.url),
            timeout,
            meta.expected_status.as_deref(),
        )
        .await;
        self.apply_delays(results.clone());
        results
    }

    fn last_delays(&self) -> HashMap<String, Option<u64>> {
        self.delays.read().clone()
    }

    fn interval_secs(&self) -> Option<u64> {
        (self.interval_secs > 0).then_some(self.interval_secs)
    }

    fn active_member_outbound(&self) -> Option<(String, Arc<dyn Outbound>)> {
        let active = self.selected.read().clone();
        self.members
            .iter()
            .find(|m| m.tag == active)
            .or_else(|| self.members.first())
            .map(|m| (m.tag.clone(), Arc::clone(&m.outbound)))
    }

    fn active_member_tag(&self) -> Option<String> {
        let active = self.selected.read().clone();
        if self.members.iter().any(|m| m.tag == active) {
            Some(active)
        } else {
            self.members.first().map(|m| m.tag.clone())
        }
    }
}

/// Distributes connections across healthy members via Round-Robin or Consistent Hashing.
pub struct LoadBalanceGroup {
    tag: String,
    members: Vec<MemberEntry>,
    strategy: LoadBalanceStrategy,
    url: String,
    interval_secs: u64,
    cursor: AtomicUsize,
    delays: RwLock<HashMap<String, Option<u64>>>,
}

impl LoadBalanceGroup {
    /// Creates a new load-balancing group.
    pub fn new(
        tag: String,
        members: Vec<(String, Arc<dyn Outbound>)>,
        strategy: LoadBalanceStrategy,
        url: String,
    ) -> Self {
        Self::with_interval(tag, members, strategy, url, 0)
    }

    /// Creates a new load-balancing group with a periodic probe interval in seconds.
    pub fn with_interval(
        tag: String,
        members: Vec<(String, Arc<dyn Outbound>)>,
        strategy: LoadBalanceStrategy,
        url: String,
        interval_secs: u64,
    ) -> Self {
        let entries: Vec<MemberEntry> = members
            .into_iter()
            .map(|(tag, outbound)| MemberEntry { tag, outbound })
            .collect();
        Self {
            tag,
            members: entries,
            strategy,
            url,
            interval_secs,
            cursor: AtomicUsize::new(0),
            delays: RwLock::new(HashMap::new()),
        }
    }

    fn pick_member(&self, meta: &SessionMetadata) -> Result<Arc<dyn Outbound>> {
        let delays = self.delays.read();
        let candidates: Vec<&MemberEntry> = if delays.is_empty() {
            self.members.iter().collect()
        } else {
            let healthy: Vec<&MemberEntry> = self
                .members
                .iter()
                .filter(|m| delays.get(&m.tag).copied().flatten().is_some())
                .collect();
            if healthy.is_empty() {
                self.members.iter().collect()
            } else {
                healthy
            }
        };

        if candidates.is_empty() {
            return Err(NebulaError::Route(format!(
                "load_balance group '{}' has no members",
                self.tag
            )));
        }

        let idx = match self.strategy {
            LoadBalanceStrategy::RoundRobin => {
                self.cursor.fetch_add(1, Ordering::Relaxed) % candidates.len()
            }
            LoadBalanceStrategy::ConsistentHash => {
                let key = meta
                    .effective_domain()
                    .map(str::to_string)
                    .unwrap_or_else(|| meta.dst.host.to_string());
                fnv1a_64(key.as_bytes()) as usize % candidates.len()
            }
        };
        Ok(Arc::clone(&candidates[idx].outbound))
    }
}

#[async_trait]
impl Outbound for LoadBalanceGroup {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "load_balance"
    }

    fn supports_udp(&self) -> bool {
        self.members.iter().any(|m| m.outbound.supports_udp())
    }

    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.pick_member(meta)?.dial_tcp(dst, meta).await
    }

    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        self.pick_member(meta)?.dial_udp(dst, meta).await
    }
}

#[async_trait]
impl ProxyGroup for LoadBalanceGroup {
    fn group_type(&self) -> &'static str {
        "load_balance"
    }

    fn members(&self) -> Vec<String> {
        self.members.iter().map(|m| m.tag.clone()).collect()
    }

    fn selected(&self) -> Option<String> {
        self.members.first().map(|m| m.tag.clone())
    }

    fn select(&self, _member: &str) -> Result<()> {
        Err(NebulaError::Unsupported(
            "load_balance group does not support manual select".into(),
        ))
    }

    async fn test_all(&self, url: Option<&str>, timeout: Duration) -> HashMap<String, Option<u64>> {
        let results = run_member_probes(&self.members, url.unwrap_or(&self.url), timeout, None).await;
        *self.delays.write() = results.clone();
        results
    }

    fn last_delays(&self) -> HashMap<String, Option<u64>> {
        self.delays.read().clone()
    }

    fn interval_secs(&self) -> Option<u64> {
        (self.interval_secs > 0).then_some(self.interval_secs)
    }

    fn active_member_outbound(&self) -> Option<(String, Arc<dyn Outbound>)> {
        self.members
            .first()
            .map(|m| (m.tag.clone(), Arc::clone(&m.outbound)))
    }
}

/// Walks nested proxy groups starting from `start_tag` to produce the full active outbound chain
/// (bounded to depth 16).
pub fn resolve_outbound_chain(start_tag: &str, groups: &[Arc<dyn ProxyGroup>]) -> Vec<String> {
    let mut chain = vec![start_tag.to_string()];
    for _ in 0..16 {
        let current = chain.last().expect("chain contains the starting tag");
        let Some(group) = groups.iter().find(|g| g.tag() == current) else {
            break;
        };
        let Some(next_tag) = group.active_member_tag() else {
            break;
        };
        if chain.contains(&next_tag) {
            break;
        }
        chain.push(next_tag);
    }
    chain
}

async fn probe_member(
    tag: String,
    ob: Arc<dyn Outbound>,
    url: String,
    timeout: Duration,
    expected_status: Option<String>,
) -> (String, Option<u64>) {
    let delay =
        probe::probe_outbound_http_delay_with_status(&ob, &url, timeout, expected_status.as_deref())
            .await;
    (tag, delay)
}

async fn run_member_probes(
    members: &[MemberEntry],
    url: &str,
    timeout: Duration,
    expected_status: Option<&str>,
) -> HashMap<String, Option<u64>> {
    const MAX_CONCURRENT_PROBES: usize = 16;

    let mut iter = members.iter().map(|m| (m.tag.clone(), Arc::clone(&m.outbound)));
    let mut futs = FuturesUnordered::new();
    let mut results = HashMap::with_capacity(members.len());

    for _ in 0..MAX_CONCURRENT_PROBES {
        let Some((tag, ob)) = iter.next() else {
            break;
        };
        futs.push(probe_member(
            tag,
            ob,
            url.to_string(),
            timeout,
            expected_status.map(ToString::to_string),
        ));
    }

    while let Some((tag, delay)) = futs.next().await {
        results.insert(tag, delay);
        if let Some((next_tag, next_ob)) = iter.next() {
            futs.push(probe_member(
                next_tag,
                next_ob,
                url.to_string(),
                timeout,
                expected_status.map(ToString::to_string),
            ));
        }
    }

    results
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Builds all configured proxy groups in topological dependency order and registers them
/// into `outbounds`.
pub fn build_groups(
    configs: &[GroupConfig],
    outbounds: &mut HashMap<String, Arc<dyn Outbound>>,
) -> Result<Vec<Arc<dyn ProxyGroup>>> {
    let by_tag: HashMap<&str, &GroupConfig> = configs.iter().map(|g| (g.tag.as_str(), g)).collect();
    let mut built_groups: HashMap<String, Arc<dyn ProxyGroup>> = HashMap::new();
    let mut visiting = HashSet::new();
    let mut ordered = Vec::new();

    for cfg in configs {
        build_group_one(
            cfg.tag.as_str(),
            &by_tag,
            outbounds,
            &mut visiting,
            &mut built_groups,
            &mut ordered,
        )?;
    }
    Ok(ordered)
}

fn build_group_one(
    tag: &str,
    configs: &HashMap<&str, &GroupConfig>,
    outbounds: &mut HashMap<String, Arc<dyn Outbound>>,
    visiting: &mut HashSet<String>,
    built: &mut HashMap<String, Arc<dyn ProxyGroup>>,
    ordered: &mut Vec<Arc<dyn ProxyGroup>>,
) -> Result<Arc<dyn Outbound>> {
    if let Some(existing) = outbounds.get(tag) {
        return Ok(Arc::clone(existing));
    }
    let cfg = configs
        .get(tag)
        .ok_or_else(|| NebulaError::Config(format!("unknown proxy group or outbound '{tag}'")))?;
    if !visiting.insert(tag.to_string()) {
        return Err(NebulaError::Validation(format!(
            "group cycle detected at '{tag}'"
        )));
    }

    let mut members = Vec::with_capacity(cfg.members.len());
    for member_tag in &cfg.members {
        let member_ob = build_group_one(member_tag, configs, outbounds, visiting, built, ordered)?;
        members.push((member_tag.clone(), member_ob));
    }

    let meta = GroupMeta {
        hidden: cfg.hidden,
        icon: cfg.icon.clone(),
        test_url: None,
        expected_status: cfg.expected_status.clone(),
        disable_udp: cfg.disable_udp,
    };
    let group: Arc<dyn ProxyGroup> = match &cfg.kind {
        GroupKind::Selector { default } => {
            let g = SelectorGroup::new(cfg.tag.clone(), members, default.clone());
            g.set_meta(meta);
            Arc::new(g)
        }
        GroupKind::UrlTest {
            url,
            interval_secs,
            tolerance_ms,
        } => {
            let g = UrlTestGroup::with_interval(
                cfg.tag.clone(),
                members,
                url.clone(),
                *interval_secs,
                *tolerance_ms,
            );
            g.set_meta(meta);
            Arc::new(g)
        }
        GroupKind::Fallback { url, interval_secs } => {
            let g = FallbackGroup::with_interval(
                cfg.tag.clone(),
                members,
                url.clone(),
                *interval_secs,
            );
            g.set_meta(meta);
            Arc::new(g)
        }
        GroupKind::LoadBalance {
            strategy,
            url,
            interval_secs,
        } => Arc::new(LoadBalanceGroup::with_interval(
            cfg.tag.clone(),
            members,
            *strategy,
            url.clone(),
            *interval_secs,
        )),
    };

    let as_outbound: Arc<dyn Outbound> = group.clone();
    visiting.remove(tag);
    outbounds.insert(tag.to_string(), Arc::clone(&as_outbound));
    built.insert(tag.to_string(), Arc::clone(&group));
    ordered.push(group);
    Ok(as_outbound)
}

#[cfg(test)]
mod tests {
    use nebula_core::Network;

    use super::*;

    struct TagOutbound(&'static str);

    #[async_trait]
    impl Outbound for TagOutbound {
        fn tag(&self) -> &str {
            self.0
        }
        fn kind(&self) -> &'static str {
            "mock"
        }
        fn supports_udp(&self) -> bool {
            false
        }
        async fn dial_tcp(
            &self,
            _dst: &TargetAddr,
            _meta: &SessionMetadata,
        ) -> Result<ProxyStream> {
            Err(NebulaError::Internal(self.0.into()))
        }
        async fn dial_udp(
            &self,
            _dst: &TargetAddr,
            _meta: &SessionMetadata,
        ) -> Result<Box<dyn PacketConn>> {
            Err(NebulaError::Unsupported("no udp".into()))
        }
    }

    fn mock_members() -> Vec<(String, Arc<dyn Outbound>)> {
        vec![
            ("a".into(), Arc::new(TagOutbound("a"))),
            ("b".into(), Arc::new(TagOutbound("b"))),
            ("c".into(), Arc::new(TagOutbound("c"))),
        ]
    }

    fn sample_meta(domain: &str) -> SessionMetadata {
        SessionMetadata::new(
            "in",
            "mixed",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            TargetAddr::from_domain(domain, 443),
        )
    }

    #[tokio::test]
    async fn selector_urltest_fallback_and_loadbalance() {
        // Selector
        let sel = SelectorGroup::new("sel".into(), mock_members(), Some("b".into()));
        assert_eq!(sel.selected().as_deref(), Some("b"));
        sel.select("c").unwrap();
        assert_eq!(sel.selected().as_deref(), Some("c"));
        assert!(sel.select("missing").is_err());

        // UrlTest with hysteresis tolerance
        let ut = UrlTestGroup::new("ut".into(), mock_members(), "http://127.0.0.1/".into(), 50);
        let d1: HashMap<String, Option<u64>> = [
            ("a".into(), Some(100)),
            ("b".into(), Some(60)),
            ("c".into(), None),
        ]
        .into_iter()
        .collect();
        ut.apply_delays(d1);
        assert_eq!(ut.selected().as_deref(), Some("b"));

        // Improvement of 20ms (< 50ms tolerance) should NOT switch
        let d2: HashMap<String, Option<u64>> = [
            ("a".into(), Some(40)),
            ("b".into(), Some(60)),
            ("c".into(), None),
        ]
        .into_iter()
        .collect();
        ut.apply_delays(d2);
        assert_eq!(ut.selected().as_deref(), Some("b"));

        // Fallback picks first healthy
        let fb = FallbackGroup::new("fb".into(), mock_members(), "http://127.0.0.1/".into());
        fb.apply_delays(
            [
                ("a".into(), None),
                ("b".into(), Some(90)),
                ("c".into(), Some(20)),
            ]
            .into(),
        );
        assert_eq!(fb.selected().as_deref(), Some("b"));

        // LoadBalance round-robin and consistent hash stickiness
        let rr = LoadBalanceGroup::new(
            "rr".into(),
            mock_members(),
            LoadBalanceStrategy::RoundRobin,
            "http://127.0.0.1/".into(),
        );
        let m = sample_meta("example.com");
        let t1 = rr.dial_tcp(&m.dst, &m).await.err().unwrap().to_string();
        let t2 = rr.dial_tcp(&m.dst, &m).await.err().unwrap().to_string();
        assert_ne!(t1, t2);

        let ch = LoadBalanceGroup::new(
            "ch".into(),
            mock_members(),
            LoadBalanceStrategy::ConsistentHash,
            "http://127.0.0.1/".into(),
        );
        let c1 = ch.dial_tcp(&m.dst, &m).await.err().unwrap().to_string();
        let c2 = ch.dial_tcp(&m.dst, &m).await.err().unwrap().to_string();
        assert_eq!(c1, c2);
    }
}
