//! Core runtime orchestrator wiring together DNS, sniffer, router, outbounds, groups,
//! inbounds, hot-reload, and the Axum control API.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use nebula_api::{
    ControlPlane, GroupInfo, KernelInfo, LogEntry, MemoryInfo, OutboundInfo, PatchConfigRequest,
    ProviderInfo, RuleSummary, build_router_with_shutdown,
};
use nebula_config::{
    ConfigFormat, InboundKind, KernelMode, NebulaConfig, OutboundConfig, RuleAction,
    RuleSetBehavior, RuleSetFormat, load_from_file_with_home, load_from_str_with_home,
};
use nebula_core::{
    ConnId, ConnTracker, ConnectionSnapshot, DnsResolver, NebulaError, Network, Outbound,
    Packet, PacketConn, ProxyStream, ResolveStrategy, Result, SessionMetadata, TargetAddr,
    copy_bidirectional_refs, copy_bidirectional_tcp,
};
use nebula_dns::{DnsServer, FakeIpPool, GeoIpLookupFn, NebulaDnsResolver};
use nebula_group::{ProxyGroup, build_groups, probe_outbound_http_delay, resolve_outbound_chain};
use nebula_inbound::{
    DnsInbound, HttpInbound, MixedInbound, RedirectInbound, SessionHandler, Socks5Inbound,
    TproxyInbound, TunnelInbound,
};
use nebula_outbound::OutboundRegistry;
use nebula_provider::{load_proxy_provider_with_meta, load_rule_provider};
use nebula_router::{
    CompiledRouter, CompiledRuleSet, ExplainQuery, GeoIpDb, GeoSiteDb, RouteDecision, RuleSetKind,
    decode_nrs, lookup_process, parse_text_ruleset,
};
use nebula_sniffer::Sniffer;
use nebula_transport::OutboundMapSlot;
use nebula_tun::TunInbound;
use parking_lot::RwLock;
use regex::Regex;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::log_bus::LogBus;

/// Immutable runtime snapshot swapped atomically on hot-reload.
pub struct RuntimeState {
    /// Active validated config.
    pub config: NebulaConfig,
    /// Built-in DNS resolver (with Fake-IP pool).
    pub dns: Arc<NebulaDnsResolver>,
    /// Protocol sniffer.
    pub sniffer: Sniffer,
    /// Compiled routing engine.
    pub router: CompiledRouter,
    /// Outbound + group lookup table (shared via `Arc` to avoid duplication and enable `Weak` back-refs).
    pub outbounds: Arc<HashMap<String, Arc<dyn Outbound>>>,
    /// Ordered proxy groups for API inspection and mutation.
    pub groups: Vec<Arc<dyn ProxyGroup>>,
}

impl RuntimeState {
    /// Compiles a complete runtime snapshot from a validated [`NebulaConfig`].
    pub fn build(config: NebulaConfig) -> Result<Self> {
        Self::build_with_fake_ip(config, None)
    }

    /// Compiles a runtime snapshot optionally reusing a compatible [`FakeIpPool`] and [`nebula_dns::DnsCache`].
    pub fn build_with_fake_ip(
        config: NebulaConfig,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
    ) -> Result<Self> {
        Self::build_full(config, reusable_fake_ip, None, &[], HashMap::new())
    }

    /// Compiles a runtime snapshot with optional shared Fake-IP pool, DNS cache, cached provider outbounds, and rule sets.
    pub fn build_full(
        config: NebulaConfig,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
        reusable_dns_cache: Option<Arc<nebula_dns::DnsCache>>,
        extra_outbounds: &[OutboundConfig],
        extra_rule_sets: HashMap<String, Arc<CompiledRuleSet>>,
    ) -> Result<Self> {
        let (geoip, geosite) = load_geodata(&config);
        let geoip_fn: Option<GeoIpLookupFn> = geoip.as_ref().map(|db| {
            let db_c = Arc::clone(db);
            Arc::new(move |ip| db_c.lookup_country(ip)) as GeoIpLookupFn
        });
        let dns = NebulaDnsResolver::from_config_with_shared(
            &config.dns,
            None,
            geoip_fn,
            config.kernel.ipv6,
            reusable_fake_ip,
            reusable_dns_cache,
        )?;
        let dns_trait: Arc<dyn DnsResolver> = dns.clone();

        let mut all_outbounds = config.outbounds.clone();
        for eo in extra_outbounds {
            if !all_outbounds.iter().any(|o| o.tag == eo.tag) {
                all_outbounds.push(eo.clone());
            }
        }

        let late_slot: OutboundMapSlot = Arc::new(RwLock::new(std::sync::Weak::new()));
        let mut out_registry = OutboundRegistry::build_with_late_slot(
            &all_outbounds,
            Arc::clone(&dns_trait),
            config.kernel.tcp_concurrent,
            Arc::clone(&late_slot),
        )?;
        let groups = build_groups(&config.groups, out_registry.as_map_mut())?;
        let outbounds = Arc::new(out_registry.into_map());
        let weak_for_late = Arc::downgrade(&outbounds);
        let weak_for_dns = Arc::downgrade(&outbounds);
        *late_slot.write() = weak_for_late;
        dns.attach_outbounds(Arc::new(move |tag: &str| {
            weak_for_dns.upgrade().and_then(|map| map.get(tag).cloned())
        }));

        let mut rule_sets = load_local_rule_sets(&config)?;
        for (k, v) in extra_rule_sets {
            rule_sets.insert(k, v);
        }
        let router = CompiledRouter::compile(&config, rule_sets, geoip, geosite)?;
        let sniffer = Sniffer::new(config.sniffer.clone());

        Ok(Self {
            config,
            dns,
            sniffer,
            router,
            outbounds,
            groups,
        })
    }

    fn resolve_action_outbound(&self, action: &RuleAction) -> Result<Arc<dyn Outbound>> {
        let tag = match action {
            RuleAction::Direct | RuleAction::Pass => "direct",
            RuleAction::Reject => "reject",
            RuleAction::RejectDrop => "reject_drop",
            RuleAction::Dns => "dns",
            RuleAction::Outbound(tag) => {
                if tag.eq_ignore_ascii_case("DIRECT")
                    || tag.eq_ignore_ascii_case("COMPATIBLE")
                    || tag.eq_ignore_ascii_case("PASS")
                {
                    "direct"
                } else if tag.eq_ignore_ascii_case("REJECT") {
                    "reject"
                } else if tag.eq_ignore_ascii_case("REJECT-DROP")
                    || tag.eq_ignore_ascii_case("REJECT_DROP")
                {
                    "reject_drop"
                } else if tag.eq_ignore_ascii_case("DNS") {
                    "dns"
                } else {
                    tag.as_str()
                }
            }
            RuleAction::SubRule(name) => {
                return Err(NebulaError::Route(format!("unresolved sub_rule '{name}'")));
            }
        };
        self.outbounds
            .get(tag)
            .cloned()
            .ok_or_else(|| NebulaError::Route(format!("outbound '{tag}' not found")))
    }
}

fn load_local_rule_sets(config: &NebulaConfig) -> Result<HashMap<String, Arc<CompiledRuleSet>>> {
    let mut map = HashMap::new();
    for prov in &config.providers.rules {
        let candidate = prov.path.clone().or_else(|| {
            let p = std::path::PathBuf::from(&prov.source);
            p.exists().then_some(p)
        });
        let Some(path) = candidate else {
            continue;
        };
        if !path.exists() {
            continue;
        }
        let kind = match prov.behavior {
            nebula_config::RuleSetBehavior::Domain => RuleSetKind::Domain,
            nebula_config::RuleSetBehavior::IpCidr => RuleSetKind::IpCidr,
            nebula_config::RuleSetBehavior::Mixed => RuleSetKind::Mixed,
        };
        let compiled = match prov.format {
            RuleSetFormat::Nrs => {
                let raw = std::fs::read(&path)?;
                decode_nrs(&raw)?
            }
            RuleSetFormat::Text | RuleSetFormat::Yaml => {
                let text = std::fs::read_to_string(&path)?;
                parse_text_ruleset(&text, kind)?.compile()?
            }
        };
        map.insert(prov.tag.clone(), Arc::new(compiled));
    }
    Ok(map)
}

fn load_geodata(config: &NebulaConfig) -> (Option<Arc<GeoIpDb>>, Option<Arc<GeoSiteDb>>) {
    let Some(dir) = &config.kernel.geodata_dir else {
        return (None, None);
    };
    let geoip = ["GeoIP.mmdb", "geoip.mmdb", "Country.mmdb"]
        .iter()
        .map(|name| dir.join(name))
        .find(|p| p.exists())
        .and_then(|p| GeoIpDb::from_file(&p).ok())
        .map(Arc::new);
    let geosite_dir = dir.join("geosite");
    let geosite = if geosite_dir.is_dir() {
        GeoSiteDb::load_dir(&geosite_dir).ok().map(Arc::new)
    } else {
        ["geosite.dat", "GeoSite.dat"]
            .iter()
            .map(|name| dir.join(name))
            .find(|p| p.exists())
            .and_then(|p| GeoSiteDb::from_dat_file(&p).ok())
            .map(Arc::new)
    };
    (geoip, geosite)
}

/// Bound listener addresses reported after [`NebulaKernel::start`].
#[derive(Debug, Clone, Default)]
pub struct BoundAddresses {
    /// Bound inbound tag -> TCP socket address.
    pub inbounds: HashMap<String, SocketAddr>,
    /// Bound built-in DNS UDP/TCP address.
    pub dns: Option<SocketAddr>,
    /// Bound control API address.
    pub api: Option<SocketAddr>,
    /// Bound Unix domain socket IPC path (`external-controller-unix`).
    pub unix_socket: Option<std::path::PathBuf>,
    /// Bound Windows named pipe path (`external-controller-pipe`).
    pub named_pipe: Option<String>,
}

struct ActiveListener {
    sig: String,
    cancel: CancellationToken,
    bound: Option<SocketAddr>,
    join: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Default)]
struct ManagedListeners {
    inbounds: HashMap<String, ActiveListener>,
    dns: Option<ActiveListener>,
    api_tcp: Option<ActiveListener>,
    api_unix: Option<ActiveListener>,
    #[cfg(windows)]
    api_pipe: Option<ActiveListener>,
}

type ProviderProxiesCache = HashMap<String, (Vec<OutboundInfo>, Option<serde_json::Value>)>;
type DelayHistoryMap = HashMap<String, Vec<(chrono::DateTime<chrono::Utc>, u64)>>;

/// Single shared runtime coordinator referenced by the kernel handle, Control API,
/// background schedulers, and session handlers so updates never split locks or generations.
struct SharedRuntime {
    state: ArcSwap<RuntimeState>,
    dns_slot: Arc<ArcSwap<NebulaDnsResolver>>,
    /// Serializes state swaps between config reload, provider refresh, and geodata update.
    update_lock: parking_lot::Mutex<()>,
    /// Monotonically incremented on every state swap to prevent stale async refreshes from overwriting.
    generation: AtomicU64,
    provider_stats: RwLock<HashMap<String, (usize, u64)>>,
    provider_proxies: RwLock<ProviderProxiesCache>,
    cached_provider_outbounds: RwLock<HashMap<String, Vec<OutboundConfig>>>,
    cached_rule_sets: RwLock<HashMap<String, Arc<CompiledRuleSet>>>,
    delay_history: RwLock<DelayHistoryMap>,
    config_path: RwLock<Option<std::path::PathBuf>>,
    home_dir: RwLock<Option<std::path::PathBuf>>,
    listeners: tokio::sync::Mutex<ManagedListeners>,
    tracker: Arc<ConnTracker>,
    /// Atomic connection admission count enforcing `max_connections` strictly under concurrency.
    admitted_connections: AtomicU64,
    /// Global semaphore bounding concurrent outbound delay probes.
    probe_semaphore: Arc<tokio::sync::Semaphore>,
    log_bus: Arc<LogBus>,
    started_at: Instant,
    cancel: CancellationToken,
}

struct OwnedAdmissionGuard(Arc<SharedRuntime>);

impl OwnedAdmissionGuard {
    fn try_acquire(shared: &Arc<SharedRuntime>, limit: usize) -> Option<Self> {
        if limit == 0 {
            shared.admitted_connections.fetch_add(1, Ordering::Relaxed);
            return Some(Self(Arc::clone(shared)));
        }
        let max = limit as u64;
        let mut cur = shared.admitted_connections.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match shared.admitted_connections.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(shared))),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for OwnedAdmissionGuard {
    fn drop(&mut self) {
        self.0.admitted_connections.fetch_sub(1, Ordering::Release);
    }
}

const MAX_UDP_NAT_PER_SESSION: usize = 1024;
const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONCURRENT_HEALTHCHECK_PROBES: usize = 16;

struct NatTableGuard(
    HashMap<TargetAddr, (tokio::sync::mpsc::Sender<Packet>, tokio::task::JoinHandle<()>)>,
);

impl Drop for NatTableGuard {
    fn drop(&mut self) {
        for (_, (_, h)) in self.0.drain() {
            h.abort();
        }
    }
}

/// Main Nebula proxy kernel runtime.
pub struct NebulaKernel {
    shared: Arc<SharedRuntime>,
    bound: BoundAddresses,
}

impl NebulaKernel {
    /// Validates configuration, builds runtime state, and starts all configured listeners.
    pub async fn start(config: NebulaConfig) -> Result<Arc<Self>> {
        Self::start_with_options(config, None, None).await
    }

    /// Starts the kernel recording an optional config file path and Mihomo home directory (`-d`).
    pub async fn start_with_options(
        config: NebulaConfig,
        config_path: Option<std::path::PathBuf>,
        home_dir: Option<std::path::PathBuf>,
    ) -> Result<Arc<Self>> {
        Self::start_with_log_bus(config, config_path, home_dir, None).await
    }

    /// Starts the kernel optionally attaching an external [`LogBus`] (used by CLI tracing bridge).
    pub async fn start_with_log_bus(
        config: NebulaConfig,
        config_path: Option<std::path::PathBuf>,
        home_dir: Option<std::path::PathBuf>,
        external_log_bus: Option<Arc<LogBus>>,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        let initial_state = Arc::new(RuntimeState::build(config.clone())?);
        if let Some(sel_path) = &config.kernel.store_selected
            && sel_path.exists()
            && let Ok(raw) = std::fs::read(sel_path)
            && let Ok(saved) = serde_json::from_slice::<HashMap<String, String>>(&raw)
        {
            apply_saved_selections(&initial_state.groups, &saved);
        }

        let dns_slot = Arc::new(ArcSwap::from(Arc::clone(&initial_state.dns)));
        let log_bus = external_log_bus.unwrap_or_else(|| {
            Arc::new(LogBus::new_with_enabled(
                config.logging.ring_buffer_size,
                false,
            ))
        });
        let cancel = CancellationToken::new();

        let shared = Arc::new(SharedRuntime {
            state: ArcSwap::from(Arc::clone(&initial_state)),
            dns_slot: Arc::clone(&dns_slot),
            update_lock: parking_lot::Mutex::new(()),
            generation: AtomicU64::new(0),
            provider_stats: RwLock::new(HashMap::new()),
            provider_proxies: RwLock::new(HashMap::new()),
            cached_provider_outbounds: RwLock::new(HashMap::new()),
            cached_rule_sets: RwLock::new(HashMap::new()),
            delay_history: RwLock::new(HashMap::new()),
            config_path: RwLock::new(config_path),
            home_dir: RwLock::new(home_dir.or_else(|| config.kernel.home_dir.clone())),
            listeners: tokio::sync::Mutex::new(ManagedListeners::default()),
            tracker: Arc::new(ConnTracker::new(512)),
            admitted_connections: AtomicU64::new(0),
            probe_semaphore: Arc::new(tokio::sync::Semaphore::new(32)),
            log_bus: Arc::clone(&log_bus),
            started_at: Instant::now(),
            cancel: cancel.clone(),
        });

        let api_kernel = Arc::new(Self {
            shared: Arc::clone(&shared),
            bound: BoundAddresses::default(),
        });

        let bound = api_kernel.reconcile_listeners(&config).await?;

        log_bus.publish("INFO", "nebula-runtime", "kernel started");
        info!(?bound, "Nebula kernel started");

        // Return a fresh handle carrying actual bound addresses while sharing the exact same SharedRuntime.
        let final_kernel = Arc::new(Self {
            shared: Arc::clone(&shared),
            bound,
        });

        // Spawn background group health-check scheduler.
        {
            let k = Arc::clone(&final_kernel);
            let c = cancel.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut last_run: HashMap<String, Instant> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tick.tick() => {
                            let groups = k.state().groups.clone();
                            let active_tags: HashSet<&str> =
                                groups.iter().map(|g| g.tag()).collect();
                            last_run.retain(|tag, _| active_tags.contains(tag.as_str()));
                            let now = Instant::now();
                            for g in &groups {
                                let Some(interval) = g.interval_secs() else {
                                    continue;
                                };
                                let due = last_run
                                    .get(g.tag())
                                    .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(interval));
                                if due {
                                    last_run.insert(g.tag().to_string(), now);
                                    let _ = g.test_all(None, Duration::from_secs(5)).await;
                                }
                            }
                        }
                    }
                }
            });
        }

        // Spawn startup provider preload + periodic auto-refresh scheduler if configured.
        if !config.providers.proxies.is_empty() || !config.providers.rules.is_empty() {
            let k = Arc::clone(&final_kernel);
            let c = cancel.clone();
            let min_interval = config
                .providers
                .proxies
                .iter()
                .map(|p| p.interval_secs)
                .chain(config.providers.rules.iter().map(|p| p.interval_secs))
                .min()
                .unwrap_or(3600)
                .max(30);
            tokio::spawn(async move {
                let _ = k.refresh_providers().await;
                let mut tick = tokio::time::interval(Duration::from_secs(min_interval));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tick.tick() => {
                            let _ = k.refresh_providers().await;
                        }
                    }
                }
            });
        }

        // Spawn background GeoIP/GeoSite auto-update scheduler if enabled.
        if config.kernel.geodata.auto_update {
            let k = Arc::clone(&final_kernel);
            let c = cancel.clone();
            let geo_dir = config
                .kernel
                .geodata_dir
                .clone()
                .unwrap_or_else(|| std::path::PathBuf::from("geodata"));
            let interval_hours = config.kernel.geodata.update_interval_hours.max(1);
            tokio::spawn(async move {
                if !geo_dir.join("GeoIP.mmdb").exists() || !geo_dir.join("geosite.dat").exists() {
                    let _ = k.update_geodata().await;
                }
                let mut tick = tokio::time::interval(Duration::from_secs(interval_hours * 3600));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tick.tick() => {
                            let _ = k.update_geodata().await;
                        }
                    }
                }
            });
        }

        Ok(final_kernel)
    }

    /// Returns the actual socket addresses bound by inbounds, DNS, and API.
    pub fn bound_addresses(&self) -> &BoundAddresses {
        &self.bound
    }

    /// Returns a lock-free snapshot of the current [`RuntimeState`].
    pub fn state(&self) -> Arc<RuntimeState> {
        self.shared.state.load_full()
    }

    /// Returns the shared [`LogBus`] used for live log streaming.
    pub fn log_bus(&self) -> Arc<LogBus> {
        Arc::clone(&self.shared.log_bus)
    }

    /// Reconciles live listeners (inbounds, TUN, DNS, TCP API, Unix socket IPC, named pipe IPC)
    /// against `config`. Unchanged listeners stay alive with zero interruption.
    async fn reconcile_listeners(&self, config: &NebulaConfig) -> Result<BoundAddresses> {
        let mut mgr = self.shared.listeners.lock().await;
        let handler: Arc<dyn SessionHandler> = Arc::new(KernelSessionHandler {
            shared: Arc::clone(&self.shared),
        });
        let dns_slot = Arc::clone(&self.shared.dns_slot);
        let root_cancel = &self.shared.cancel;
        let mut bound = BoundAddresses::default();

        // 1. Reconcile inbounds
        let desired_sigs: HashMap<String, String> = config
            .inbounds
            .iter()
            .map(|ib| {
                (
                    ib.tag.clone(),
                    serde_json::to_string(&ib.kind).unwrap_or_default(),
                )
            })
            .collect();
        let mut stopped_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let stale_tags: Vec<String> = mgr
            .inbounds
            .iter()
            .filter_map(|(tag, existing)| {
                if desired_sigs.get(tag).is_some_and(|s| s == &existing.sig) {
                    if let Some(a) = existing.bound {
                        bound.inbounds.insert(tag.clone(), a);
                    }
                    None
                } else {
                    Some(tag.clone())
                }
            })
            .collect();
        for tag in stale_tags {
            if let Some(existing) = mgr.inbounds.remove(&tag) {
                existing.cancel.cancel();
                if let Some(h) = existing.join {
                    stopped_handles.push(h);
                }
            }
        }
        // Wait briefly for cancelled inbound tasks to release their sockets before rebinding.
        for h in stopped_handles {
            let _ = tokio::time::timeout(Duration::from_millis(500), h).await;
        }
        let mut added: Vec<(String, ActiveListener)> = Vec::new();
        let bind_res: Result<()> = (async {
        for ib in &config.inbounds {
            let tag = ib.tag.clone();
            if mgr.inbounds.contains_key(&tag) {
                continue;
            }
            let sig = desired_sigs.get(&tag).cloned().unwrap_or_default();
            let c = root_cancel.child_token();
            let mut bound_addr = None;
            let handle = match &ib.kind {
                InboundKind::Mixed { listen, users, udp } => {
                    let listener = TcpListener::bind(*listen).await?;
                    let addr = listener.local_addr()?;
                    bound_addr = Some(addr);
                    bound.inbounds.insert(tag.clone(), addr);
                    let inbound =
                        MixedInbound::new(tag.clone(), addr, users.clone(), *udp, Arc::clone(&handler));
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = inbound.serve(listener, cc).await;
                    })
                }
                InboundKind::Socks5 { listen, users, udp } => {
                    let listener = TcpListener::bind(*listen).await?;
                    let addr = listener.local_addr()?;
                    bound_addr = Some(addr);
                    bound.inbounds.insert(tag.clone(), addr);
                    let inbound =
                        Socks5Inbound::new(tag.clone(), addr, users.clone(), *udp, Arc::clone(&handler));
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = inbound.serve(listener, cc).await;
                    })
                }
                InboundKind::Http { listen, users } => {
                    let listener = TcpListener::bind(*listen).await?;
                    let addr = listener.local_addr()?;
                    bound_addr = Some(addr);
                    bound.inbounds.insert(tag.clone(), addr);
                    let inbound =
                        HttpInbound::new(tag.clone(), addr, users.clone(), Arc::clone(&handler));
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = inbound.serve(listener, cc).await;
                    })
                }
                InboundKind::Tunnel {
                    listen,
                    target,
                    udp,
                } => {
                    let target_addr: TargetAddr = target.parse()?;
                    let tcp = TcpListener::bind(*listen).await?;
                    let addr = tcp.local_addr()?;
                    bound_addr = Some(addr);
                    bound.inbounds.insert(tag.clone(), addr);
                    let udp_sock = if *udp {
                        Some(Arc::new(UdpSocket::bind(addr).await?))
                    } else {
                        None
                    };
                    let inbound = TunnelInbound::new(
                        tag.clone(),
                        addr,
                        target_addr,
                        *udp,
                        Arc::clone(&handler),
                    );
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = inbound.serve(tcp, udp_sock, cc).await;
                    })
                }
                InboundKind::Dns { listen, enable_tcp } => {
                    let inbound = DnsInbound::from_shared(
                        tag.clone(),
                        Arc::clone(&dns_slot),
                        *listen,
                        *enable_tcp,
                    );
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, cc).await;
                    })
                }
                InboundKind::Tproxy { listen, udp } => {
                    let inbound =
                        TproxyInbound::new(tag.clone(), *listen, *udp, Arc::clone(&handler));
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, cc).await;
                    })
                }
                InboundKind::Redirect { listen } => {
                    let inbound = RedirectInbound::new(tag.clone(), *listen, Arc::clone(&handler));
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, cc).await;
                    })
                }
                InboundKind::Tun {
                    interface_name,
                    ipv4_cidr,
                    ipv6_cidr,
                    mtu,
                    auto_route,
                    strict_route,
                    ..
                } => {
                    let inbound = TunInbound::new(
                        tag.clone(),
                        interface_name.clone(),
                        *ipv4_cidr,
                        *ipv6_cidr,
                        *mtu,
                        *auto_route,
                        *strict_route,
                        Arc::clone(&handler),
                    );
                    let cc = c.clone();
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, cc).await;
                    })
                }
            };
            added.push((
                tag,
                ActiveListener {
                    sig,
                    cancel: c,
                    bound: bound_addr,
                    join: Some(handle),
                },
            ));
        }
        Ok(())
        })
        .await;
        if let Err(err) = bind_res {
            for (_, listener) in added {
                listener.cancel.cancel();
                if let Some(mut h) = listener.join {
                    if tokio::time::timeout(Duration::from_millis(200), &mut h)
                        .await
                        .is_err()
                    {
                        h.abort();
                    }
                }
            }
            return Err(err);
        }
        for (tag, listener) in added {
            mgr.inbounds.insert(tag, listener);
        }

        // 2. Reconcile DNS server
        let dns_sig = if config.dns.enabled {
            config
                .dns
                .listen
                .map(|addr| format!("{addr}|{}", config.dns.enable_tcp))
        } else {
            None
        };
        if let Some(ref sig) = dns_sig {
            if let Some(existing) = mgr.dns.as_ref()
                && &existing.sig == sig
            {
                bound.dns = existing.bound;
            } else {
                if let Some(old) = mgr.dns.take() {
                    old.cancel.cancel();
                    if let Some(h) = old.join {
                        let _ = tokio::time::timeout(Duration::from_millis(500), h).await;
                    }
                }
                if let Some(listen) = config.dns.listen {
                    let udp = Arc::new(UdpSocket::bind(listen).await?);
                    let addr = udp.local_addr()?;
                    let tcp = if config.dns.enable_tcp {
                        Some(TcpListener::bind(addr).await?)
                    } else {
                        None
                    };
                    bound.dns = Some(addr);
                    let dns_srv =
                        DnsServer::from_shared(Arc::clone(&dns_slot), addr, config.dns.enable_tcp);
                    let c = root_cancel.child_token();
                    let cc = c.clone();
                    let handle = tokio::spawn(async move {
                        let _ = dns_srv.serve_sockets(udp, tcp, cc).await;
                    });
                    mgr.dns = Some(ActiveListener {
                        sig: sig.clone(),
                        cancel: c,
                        bound: Some(addr),
                        join: Some(handle),
                    });
                }
            }
        } else if let Some(old) = mgr.dns.take() {
            old.cancel.cancel();
            if let Some(h) = old.join {
                let _ = tokio::time::timeout(Duration::from_millis(500), h).await;
            }
        }

        let api_handle: Arc<Self> = Arc::new(Self {
            shared: Arc::clone(&self.shared),
            bound: BoundAddresses::default(),
        });

        // 3. Reconcile TCP Control API
        let api_sig = config.api.enabled.then(|| {
            format!(
                "{}|{:?}|{}|{}|{:?}",
                config.api.listen,
                config.api.secret,
                config.api.enable_ws,
                config.api.clash_compat,
                config.api.external_ui
            )
        });
        if let Some(ref sig) = api_sig {
            if let Some(existing) = mgr.api_tcp.as_ref()
                && &existing.sig == sig
            {
                bound.api = existing.bound;
            } else {
                if let Some(old) = mgr.api_tcp.take() {
                    old.cancel.cancel();
                    if let Some(mut h) = old.join
                        && tokio::time::timeout(Duration::from_millis(500), &mut h)
                            .await
                            .is_err()
                    {
                        h.abort();
                    }
                }
                let listener = TcpListener::bind(config.api.listen).await?;
                let addr = listener.local_addr()?;
                bound.api = Some(addr);
                let c = root_cancel.child_token();
                let app = build_router_with_shutdown(
                    api_handle.clone(),
                    config.api.secret.clone(),
                    config.api.enable_ws,
                    config.api.clash_compat,
                    config.api.external_ui.clone(),
                    c.clone(),
                );
                let cc = c.clone();
                let handle = tokio::spawn(async move {
                    let _ = axum::serve(listener, app)
                        .with_graceful_shutdown(async move {
                            cc.cancelled().await;
                        })
                        .await;
                });
                mgr.api_tcp = Some(ActiveListener {
                    sig: sig.clone(),
                    cancel: c,
                    bound: Some(addr),
                    join: Some(handle),
                });
            }
        } else if let Some(old) = mgr.api_tcp.take() {
            old.cancel.cancel();
            if let Some(mut h) = old.join
                && tokio::time::timeout(Duration::from_millis(500), &mut h)
                    .await
                    .is_err()
            {
                h.abort();
            }
        }

        // 4. Reconcile Unix Socket IPC (`external-controller-unix`, secret bypassed per Mihomo spec)
        #[cfg(unix)]
        {
            let unix_sig = config
                .api
                .unix_socket
                .as_ref()
                .map(|p| format!("{}|{:?}", p.display(), config.api.external_ui));
            if let Some(ref sig) = unix_sig {
                if mgr.api_unix.as_ref().is_some_and(|e| &e.sig == sig) {
                    bound.unix_socket = config.api.unix_socket.clone();
                } else {
                    if let Some(old) = mgr.api_unix.take() {
                        old.cancel.cancel();
                        if let Some(mut h) = old.join
                            && tokio::time::timeout(Duration::from_millis(500), &mut h)
                                .await
                                .is_err()
                        {
                            h.abort();
                        }
                    }
                    if let Some(sock_path) = config.api.unix_socket.clone() {
                        bound.unix_socket = Some(sock_path.clone());
                        let c = root_cancel.child_token();
                        let app = build_router_with_shutdown(
                            api_handle.clone(),
                            None,
                            config.api.enable_ws,
                            true,
                            config.api.external_ui.clone(),
                            c.clone(),
                        );
                        let cc = c.clone();
                        let handle = tokio::spawn(async move {
                            if let Err(e) = nebula_api::serve_ipc_unix(sock_path, app, cc).await {
                                tracing::error!(error = %e, "Unix IPC server error");
                            }
                        });
                        mgr.api_unix = Some(ActiveListener {
                            sig: sig.clone(),
                            cancel: c,
                            bound: None,
                            join: Some(handle),
                        });
                    }
                }
            } else if let Some(old) = mgr.api_unix.take() {
                old.cancel.cancel();
                if let Some(mut h) = old.join
                    && tokio::time::timeout(Duration::from_millis(500), &mut h)
                        .await
                        .is_err()
                {
                    h.abort();
                }
            }
        }

        // 5. Reconcile Windows Named Pipe IPC (`external-controller-pipe`, secret bypassed per Mihomo spec)
        #[cfg(windows)]
        {
            let pipe_sig = config
                .api
                .named_pipe
                .as_ref()
                .map(|p| format!("{p}|{:?}", config.api.external_ui));
            if let Some(ref sig) = pipe_sig {
                if mgr.api_pipe.as_ref().is_some_and(|e| &e.sig == sig) {
                    bound.named_pipe = config.api.named_pipe.clone();
                } else {
                    if let Some(old) = mgr.api_pipe.take() {
                        old.cancel.cancel();
                        if let Some(mut h) = old.join
                            && tokio::time::timeout(Duration::from_millis(500), &mut h)
                                .await
                                .is_err()
                        {
                            h.abort();
                        }
                    }
                    if let Some(pipe_name) = config.api.named_pipe.clone() {
                        bound.named_pipe = Some(pipe_name.clone());
                        let c = root_cancel.child_token();
                        let app = build_router_with_shutdown(
                            api_handle.clone(),
                            None,
                            config.api.enable_ws,
                            true,
                            config.api.external_ui.clone(),
                            c.clone(),
                        );
                        let cc = c.clone();
                        let handle = tokio::spawn(async move {
                            if let Err(e) =
                                nebula_api::serve_ipc_named_pipe(pipe_name, app, cc).await
                            {
                                tracing::error!(error = %e, "Named pipe IPC server error");
                            }
                        });
                        mgr.api_pipe = Some(ActiveListener {
                            sig: sig.clone(),
                            cancel: c,
                            bound: None,
                            join: Some(handle),
                        });
                    }
                }
            } else if let Some(old) = mgr.api_pipe.take() {
                old.cancel.cancel();
                if let Some(mut h) = old.join
                    && tokio::time::timeout(Duration::from_millis(500), &mut h)
                        .await
                        .is_err()
                {
                    h.abort();
                }
            }
        }

        Ok(bound)
    }

    /// Atomically validates, builds, and swaps in a new [`NebulaConfig`].
    ///
    /// Preserves compatible Fake-IP pool, DNS cache, manual selector choices, and cached provider data.
    /// On any error, the previous active state stays completely untouched.
    pub fn reload(&self, new_config: NebulaConfig) -> Result<Vec<String>> {
        let report = new_config.validate()?;
        let _guard = self.shared.update_lock.lock();
        let prev = self.state();
        let saved_sel = collect_selections(&prev.groups);
        let prev_pool = prev.dns.fake_ip_pool();
        let reuse_pool = if prev_pool.is_compatible(&new_config.dns.fake_ip) {
            Some(prev_pool)
        } else {
            let _ = prev.dns.save_fake_ip();
            None
        };
        let reuse_cache = Some(prev.dns.cache());
        let active_proxy_tags: HashSet<&str> = new_config
            .providers
            .proxies
            .iter()
            .map(|p| p.tag.as_str())
            .collect();
        let active_rule_tags: HashSet<&str> = new_config
            .providers
            .rules
            .iter()
            .map(|p| p.tag.as_str())
            .collect();
        let cached_obs: Vec<OutboundConfig> = self
            .shared
            .cached_provider_outbounds
            .read()
            .iter()
            .filter(|(tag, _)| active_proxy_tags.contains(tag.as_str()))
            .flat_map(|(_, obs)| obs.iter().cloned())
            .collect();
        let cached_rs: HashMap<String, Arc<CompiledRuleSet>> = self
            .shared
            .cached_rule_sets
            .read()
            .iter()
            .filter(|(tag, _)| active_rule_tags.contains(tag.as_str()))
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        let next_state = RuntimeState::build_full(
            new_config,
            reuse_pool,
            reuse_cache,
            &cached_obs,
            cached_rs,
        )?;
        apply_saved_selections(&next_state.groups, &saved_sel);
        let _ = next_state.dns.save_fake_ip();
        {
            let active_p: HashSet<&str> = next_state
                .config
                .providers
                .proxies
                .iter()
                .map(|p| p.tag.as_str())
                .collect();
            let active_r: HashSet<&str> = next_state
                .config
                .providers
                .rules
                .iter()
                .map(|p| p.tag.as_str())
                .collect();
            self.shared
                .cached_provider_outbounds
                .write()
                .retain(|k, _| active_p.contains(k.as_str()));
            self.shared
                .provider_proxies
                .write()
                .retain(|k, _| active_p.contains(k.as_str()));
            self.shared
                .cached_rule_sets
                .write()
                .retain(|k, _| active_r.contains(k.as_str()));
            self.shared
                .provider_stats
                .write()
                .retain(|k, _| active_p.contains(k.as_str()) || active_r.contains(k.as_str()));
            let valid_delay_tags: HashSet<String> = next_state
                .outbounds
                .keys()
                .cloned()
                .chain(next_state.groups.iter().map(|g| g.tag().to_string()))
                .collect();
            self.shared
                .delay_history
                .write()
                .retain(|k, _| valid_delay_tags.contains(k));
        }
        let next_dns = Arc::clone(&next_state.dns);
        self.shared.state.store(Arc::new(next_state));
        self.shared.dns_slot.store(next_dns);
        self.shared.generation.fetch_add(1, Ordering::AcqRel);
        self.shared
            .log_bus
            .publish("INFO", "nebula-runtime", "configuration reloaded");
        Ok(report.warnings)
    }

    /// Atomically reloads config AND reconciles changed listeners (ports, TUN, DNS bind, API).
    pub async fn reload_and_reconcile(&self, new_config: NebulaConfig) -> Result<Vec<String>> {
        let warnings = self.reload(new_config.clone())?;
        self.reconcile_listeners(&new_config).await?;
        Ok(warnings)
    }

    /// Gracefully stops all listeners and cancels active connections.
    pub fn shutdown(&self) {
        let _ = self.state().dns.save_fake_ip();
        self.shared.cancel.cancel();
        let closed = self.shared.tracker.close_all();
        self.shared.log_bus.publish(
            "INFO",
            "nebula-runtime",
            format!("kernel shutdown signaled ({closed} connections closed)"),
        );
    }

    /// Applies a fetched geodata update only if the snapshot has not changed since `start_gen`.
    fn apply_geodata_if_current(
        &self,
        start_gen: u64,
        prev_snapshot: &Arc<RuntimeState>,
        geo_dir: std::path::PathBuf,
        summary: &nebula_provider::GeoUpdateSummary,
    ) -> Result<bool> {
        let _guard = self.shared.update_lock.lock();
        let cur = self.state();
        if self.shared.generation.load(Ordering::Acquire) != start_gen
            || !Arc::ptr_eq(prev_snapshot, &cur)
        {
            return Ok(false);
        }
        let mut cfg = cur.config.clone();
        let prev_mode = cur.router.mode();
        let saved_sel = collect_selections(&cur.groups);
        cfg.kernel.geodata_dir = Some(geo_dir);
        let prev_pool = cur.dns.fake_ip_pool();
        let reuse_pool = if prev_pool.is_compatible(&cfg.dns.fake_ip) {
            Some(prev_pool)
        } else {
            let _ = cur.dns.save_fake_ip();
            None
        };
        let active_proxy_tags: HashSet<&str> = cfg
            .providers
            .proxies
            .iter()
            .map(|p| p.tag.as_str())
            .collect();
        let active_rule_tags: HashSet<&str> = cfg
            .providers
            .rules
            .iter()
            .map(|p| p.tag.as_str())
            .collect();
        let cached_obs: Vec<OutboundConfig> = self
            .shared
            .cached_provider_outbounds
            .read()
            .iter()
            .filter(|(tag, _)| active_proxy_tags.contains(tag.as_str()))
            .flat_map(|(_, obs)| obs.iter().cloned())
            .collect();
        let cached_rs: HashMap<String, Arc<CompiledRuleSet>> = self
            .shared
            .cached_rule_sets
            .read()
            .iter()
            .filter(|(tag, _)| active_rule_tags.contains(tag.as_str()))
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        let next_state = RuntimeState::build_full(
            cfg,
            reuse_pool,
            Some(cur.dns.cache()),
            &cached_obs,
            cached_rs,
        )?;
        next_state.router.set_mode(prev_mode);
        apply_saved_selections(&next_state.groups, &saved_sel);
        let _ = next_state.dns.save_fake_ip();
        let next_dns = Arc::clone(&next_state.dns);
        self.shared.state.store(Arc::new(next_state));
        self.shared.dns_slot.store(next_dns);
        self.shared.generation.fetch_add(1, Ordering::AcqRel);
        self.shared.log_bus.publish(
            "INFO",
            "geodata",
            format!(
                "geodata updated (geoip={}, geosite={})",
                summary.geoip_updated, summary.geosite_updated
            ),
        );
        Ok(true)
    }
}

struct KernelSessionHandler {
    shared: Arc<SharedRuntime>,
}

#[async_trait]
impl SessionHandler for KernelSessionHandler {
    async fn handle_tcp_native(
        &self,
        stream: tokio::net::TcpStream,
        mut meta: SessionMetadata,
    ) -> Result<()> {
        let state = self.shared.state.load_full();
        let Some(admit_guard) =
            OwnedAdmissionGuard::try_acquire(&self.shared, state.config.kernel.max_connections)
        else {
            return Err(NebulaError::Protocol("max_connections reached".into()));
        };

        // 1. Fake-IP reverse lookup BEFORE sniffing (matching handle_tcp)
        if let Some(ip) = meta.dst.as_ip() {
            if let Some(dom) = state.dns.lookup_fake_ip(ip) {
                meta.fake_ip = Some(ip);
                meta.fake_ip_domain = Some(dom);
            } else if state.dns.is_fake_ip(ip) {
                meta.fake_ip = Some(ip);
            }
        }

        // If sniffing is required, fall back seamlessly to the general PeekStream path without re-admitting or re-resolving Fake-IP.
        if state
            .sniffer
            .should_sniff_for(&meta, state.router.needs_sniff())
        {
            return self
                .handle_tcp_inner(state, Box::new(stream), meta, admit_guard, true)
                .await;
        }
        if state
            .router
            .needs_process(state.config.kernel.find_process_mode)
        {
            meta.process = lookup_process(
                Network::Tcp,
                meta.src_addr,
                state.config.kernel.find_process_mode,
            );
        }

        let dns_ref: &dyn DnsResolver = state.dns.as_ref();
        let decision = state.router.match_session(&meta, Some(dns_ref)).await?;
        if let Some(ip) = decision.resolved_ips.first() {
            meta.resolved_ip = Some(*ip);
        }
        meta.resolved_ips = decision.resolved_ips;
        meta.matched_rule = Some(decision.matched_rule_desc);
        meta.matched_rule_type = Some(decision.rule_type);
        meta.matched_rule_payload = Some(decision.rule_payload);
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = if state.groups.is_empty() {
            vec![outbound.tag().to_string()]
        } else {
            resolve_outbound_chain(outbound.tag(), &state.groups)
        };

        let dial_target = meta.effective_target_cow().into_owned();
        let tracked = self.shared.tracker.track(meta);
        self.shared.log_bus.publish_lazy("INFO", "router", || {
            format!(
                "TCP {} -> {} via {}",
                dial_target,
                decision.action,
                outbound.tag()
            )
        });
        let idle = Duration::from_secs(state.config.kernel.idle_timeout_secs.max(10));

        let native_res = tokio::select! {
            biased;
            _ = tracked.wait_cancelled() => return Ok(()),
            r = outbound.dial_tcp_native(&dial_target, &tracked.metadata) => r,
        };
        if let Some(res) = native_res {
            let upstream = res?;
            return copy_bidirectional_tcp(
                stream,
                upstream,
                idle,
                &tracked.upload_bytes,
                &tracked.download_bytes,
                Some(self.shared.tracker.stats_ref()),
                tracked.wait_cancelled(),
            )
            .await
            .map(|_| ());
        }

        let upstream = tokio::select! {
            biased;
            _ = tracked.wait_cancelled() => return Ok(()),
            r = outbound.dial_tcp(&dial_target, &tracked.metadata) => r?,
        };
        copy_bidirectional_refs(
            stream,
            upstream,
            idle,
            &tracked.upload_bytes,
            &tracked.download_bytes,
            Some(self.shared.tracker.stats_ref()),
            tracked.wait_cancelled(),
        )
        .await
        .map(|_| ())
    }

    async fn handle_tcp(&self, stream: ProxyStream, meta: SessionMetadata) -> Result<()> {
        let state = self.shared.state.load_full();
        let Some(admit_guard) =
            OwnedAdmissionGuard::try_acquire(&self.shared, state.config.kernel.max_connections)
        else {
            return Err(NebulaError::Protocol("max_connections reached".into()));
        };
        self.handle_tcp_inner(state, stream, meta, admit_guard, false)
            .await
    }

    async fn handle_udp(
        &self,
        client: Box<dyn PacketConn>,
        meta: SessionMetadata,
    ) -> Result<()> {
        let client: Arc<dyn PacketConn> = Arc::from(client);
        let state = self.shared.state.load_full();
        if state.config.kernel.max_connections > 0
            && self.shared.admitted_connections.load(Ordering::Acquire)
                >= state.config.kernel.max_connections as u64
        {
            return Err(NebulaError::Protocol("max_connections reached".into()));
        }
        let process_info = if state
            .router
            .needs_process(state.config.kernel.find_process_mode)
        {
            lookup_process(
                Network::Udp,
                meta.src_addr,
                state.config.kernel.find_process_mode,
            )
        } else {
            None
        };

        let first_pkt = client.recv_packet().await?;
        let idle = Duration::from_secs(state.config.kernel.idle_timeout_secs.max(10));
        let shared_root = Arc::clone(&self.shared);
        let first_dst = first_pkt.dst.clone();
        let (first_tx, first_handle) = open_udp_dest_relay(
            Arc::clone(&shared_root),
            Arc::clone(&client),
            &meta,
            process_info.clone(),
            first_pkt,
            first_dst.clone(),
            idle,
        )
        .await?;
        let mut nat = NatTableGuard(HashMap::new());
        nat.0.insert(first_dst, (first_tx, first_handle));
        let mut pkt_count = 0u64;

        // Dispatch subsequent packets per destination with independent routing & Fake-IP restore.
        while let Ok(Ok(pkt)) = tokio::time::timeout(idle, client.recv_packet()).await {
            pkt_count = pkt_count.wrapping_add(1);
            if (pkt_count & 63) == 0 || nat.0.len() >= MAX_UDP_NAT_PER_SESSION {
                nat.0.retain(|_, (tx, _)| !tx.is_closed());
                if nat.0.capacity() > 256 && nat.0.len() * 4 < nat.0.capacity() {
                    nat.0.shrink_to_fit();
                }
            }
            if let Some((tx, _)) = nat.0.get(&pkt.dst) {
                let _ = tx.try_send(pkt);
                continue;
            }
            if nat.0.len() >= MAX_UDP_NAT_PER_SESSION {
                continue;
            }
            let dst = pkt.dst.clone();
            if let Ok((tx, handle)) = open_udp_dest_relay(
                Arc::clone(&shared_root),
                Arc::clone(&client),
                &meta,
                process_info.clone(),
                pkt,
                dst.clone(),
                idle,
            )
            .await
            {
                nat.0.insert(dst, (tx, handle));
            }
        }
        Ok(())
    }
}

impl KernelSessionHandler {
    async fn handle_tcp_inner(
        &self,
        state: Arc<RuntimeState>,
        stream: ProxyStream,
        mut meta: SessionMetadata,
        _admit_guard: OwnedAdmissionGuard,
        fake_ip_resolved: bool,
    ) -> Result<()> {
        // 1. Fake-IP reverse lookup (also clear evicted synthetic Fake-IPs)
        if !fake_ip_resolved && let Some(ip) = meta.dst.as_ip() {
            if let Some(dom) = state.dns.lookup_fake_ip(ip) {
                meta.fake_ip = Some(ip);
                meta.fake_ip_domain = Some(dom);
            } else if state.dns.is_fake_ip(ip) {
                meta.fake_ip = Some(ip);
            }
        }

        // 2. Linux /proc process attribution
        if state
            .router
            .needs_process(state.config.kernel.find_process_mode)
        {
            meta.process = lookup_process(
                Network::Tcp,
                meta.src_addr,
                state.config.kernel.find_process_mode,
            );
        }

        // 3. Zero-loss protocol sniffing (skip wrapper allocation entirely when disabled)
        let (raw_stream, peeked_stream): (
            Option<ProxyStream>,
            Option<nebula_sniffer::PeekStream<ProxyStream>>,
        ) = if state
            .sniffer
            .should_sniff_for(&meta, state.router.needs_sniff())
        {
            let (peeked, sniff_res) = state.sniffer.sniff_tcp(stream, &meta).await?;
            if let Some(sniff) = sniff_res {
                if state.config.sniffer.override_destination
                    && let Some(host) = &sniff.host
                {
                    meta.dst = TargetAddr::from_domain(host, meta.dst.port);
                }
                meta.sniff = Some(sniff);
            }
            (None, Some(peeked))
        } else {
            (Some(stream), None)
        };

        // 4. Route decision with lazy DNS
        let dns_ref: &dyn DnsResolver = state.dns.as_ref();
        let decision = state.router.match_session(&meta, Some(dns_ref)).await?;
        if let Some(ip) = decision.resolved_ips.first() {
            meta.resolved_ip = Some(*ip);
        }
        meta.resolved_ips = decision.resolved_ips;
        meta.matched_rule = Some(decision.matched_rule_desc);
        meta.matched_rule_type = Some(decision.rule_type);
        meta.matched_rule_payload = Some(decision.rule_payload);
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = if state.groups.is_empty() {
            vec![outbound.tag().to_string()]
        } else {
            resolve_outbound_chain(outbound.tag(), &state.groups)
        };

        let dial_target = meta.effective_target_cow().into_owned();

        debug!(
            conn_id = %meta.id,
            dst = %dial_target,
            rule = ?meta.matched_rule,
            outbound = %outbound.tag(),
            "routing TCP session"
        );

        let tracked = self.shared.tracker.track(meta);
        self.shared.log_bus.publish_lazy("INFO", "router", || {
            format!(
                "TCP {} -> {} via {}",
                dial_target,
                decision.action,
                outbound.tag()
            )
        });

        let upstream = tokio::select! {
            biased;
            _ = tracked.wait_cancelled() => return Ok(()),
            r = outbound.dial_tcp(&dial_target, &tracked.metadata) => r?,
        };
        let idle = Duration::from_secs(state.config.kernel.idle_timeout_secs.max(10));
        if let Some(peeked) = peeked_stream {
            copy_bidirectional_refs(
                peeked,
                upstream,
                idle,
                &tracked.upload_bytes,
                &tracked.download_bytes,
                Some(self.shared.tracker.stats_ref()),
                tracked.wait_cancelled(),
            )
            .await
            .map(|_| ())
        } else if let Some(raw) = raw_stream {
            copy_bidirectional_refs(
                raw,
                upstream,
                idle,
                &tracked.upload_bytes,
                &tracked.download_bytes,
                Some(self.shared.tracker.stats_ref()),
                tracked.wait_cancelled(),
            )
            .await
            .map(|_| ())
        } else {
            unreachable!("either raw_stream or peeked_stream is present")
        }
    }
}

async fn open_udp_dest_relay(
    shared_root: Arc<SharedRuntime>,
    client: Arc<dyn PacketConn>,
    meta: &SessionMetadata,
    process_info: Option<nebula_core::ProcessInfo>,
    first_pkt: Packet,
    orig_client_dst: TargetAddr,
    idle: Duration,
) -> Result<(
    tokio::sync::mpsc::Sender<Packet>,
    tokio::task::JoinHandle<()>,
)> {
    let st = shared_root.state.load_full();
    let Some(admit_guard) =
        OwnedAdmissionGuard::try_acquire(&shared_root, st.config.kernel.max_connections)
    else {
        return Err(NebulaError::Protocol("max_connections reached".into()));
    };
    let mut m = SessionMetadata::new(
        meta.inbound_tag.clone(),
        meta.inbound_type.clone(),
        Network::Udp,
        meta.src_addr,
        orig_client_dst.clone(),
    );
    m.inbound_port = meta.inbound_port;
    m.inbound_user = meta.inbound_user.clone();
    m.process = process_info;

    let orig_fake_ip = if let Some(ip) = m.dst.as_ip() {
        if let Some(dom) = st.dns.lookup_fake_ip(ip) {
            m.fake_ip = Some(ip);
            m.fake_ip_domain = Some(dom);
            Some(ip)
        } else if st.dns.is_fake_ip(ip) {
            m.fake_ip = Some(ip);
            Some(ip)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(sniff) = st.sniffer.sniff_udp(&first_pkt.payload, &m) {
        if st.config.sniffer.override_destination
            && let Some(host) = &sniff.host
        {
            m.dst = TargetAddr::from_domain(host, m.dst.port);
        }
        m.sniff = Some(sniff);
    }

    let dns_ref: &dyn DnsResolver = st.dns.as_ref();
    let decision = st.router.match_session(&m, Some(dns_ref)).await?;
    if let Some(ip) = decision.resolved_ips.first() {
        m.resolved_ip = Some(*ip);
    }
    m.resolved_ips = decision.resolved_ips;
    m.matched_rule = Some(decision.matched_rule_desc);
    m.matched_rule_type = Some(decision.rule_type);
    m.matched_rule_payload = Some(decision.rule_payload);
    let outbound = st.resolve_action_outbound(&decision.action)?;
    m.outbound_chain = if st.groups.is_empty() {
        vec![outbound.tag().to_string()]
    } else {
        resolve_outbound_chain(outbound.tag(), &st.groups)
    };

    let eff_target = m.effective_target_cow().into_owned();
    shared_root.log_bus.publish_lazy("INFO", "router", || {
        format!(
            "UDP {} -> {} via {}",
            eff_target,
            decision.action,
            outbound.tag()
        )
    });

    let mut fwd_pkt = first_pkt;
    fwd_pkt.dst = eff_target.clone();
    let (ready_tx, ready_rx) =
        tokio::sync::oneshot::channel::<Result<tokio::sync::mpsc::Sender<Packet>>>();
    let handle = tokio::spawn(async move {
        let _admit_guard = admit_guard;
        let tracked = shared_root.tracker.track(m);
        let remote = match outbound.dial_udp(&fwd_pkt.dst, &tracked.metadata).await {
            Ok(r) => r,
            Err(e) => {
                let _ = ready_tx.send(Err(e));
                return;
            }
        };
        let first_len = fwd_pkt.payload.len() as u64;
        if let Err(e) = remote.send_packet(fwd_pkt).await {
            let _ = remote.close().await;
            let _ = ready_tx.send(Err(e));
            return;
        }
        tracked.upload_bytes.fetch_add(first_len, Ordering::Relaxed);
        let stats = shared_root.tracker.stats_ref();
        stats.add_upload(first_len);

        let (tx, mut rx) = tokio::sync::mpsc::channel::<Packet>(64);
        if ready_tx.send(Ok(tx)).is_err() {
            let _ = remote.close().await;
            return;
        }

        let cancel_fut = tracked.wait_cancelled();
        tokio::pin!(cancel_fut);
        let mut last_active = tokio::time::Instant::now();
        let mut idle_sleep = std::pin::pin!(tokio::time::sleep(idle));
        let target_for_up = eff_target;

        loop {
            tokio::select! {
                _ = &mut cancel_fut => break,
                _ = &mut idle_sleep => {
                    let elapsed = last_active.elapsed();
                    if elapsed >= idle {
                        break;
                    }
                    idle_sleep.as_mut().reset(last_active + idle);
                }
                up = rx.recv() => {
                    let Some(mut pkt) = up else { break };
                    if pkt.dst != target_for_up {
                        pkt.dst = target_for_up.clone();
                    }
                    let n = pkt.payload.len() as u64;
                    if remote.send_packet(pkt).await.is_err() {
                        break;
                    }
                    tracked.upload_bytes.fetch_add(n, Ordering::Relaxed);
                    stats.add_upload(n);
                    last_active = tokio::time::Instant::now();
                }
                down = remote.recv_packet() => {
                    match down {
                        Ok(mut pkt) => {
                            if let Some(fip) = orig_fake_ip {
                                pkt.src = Some(TargetAddr {
                                    host: nebula_core::Host::Ip(fip),
                                    port: orig_client_dst.port,
                                });
                            }
                            let n = pkt.payload.len() as u64;
                            if client.send_packet(pkt).await.is_err() {
                                break;
                            }
                            tracked.download_bytes.fetch_add(n, Ordering::Relaxed);
                            stats.add_download(n);
                            last_active = tokio::time::Instant::now();
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = remote.close().await;
    });

    let tx = ready_rx
        .await
        .map_err(|_| NebulaError::Closed("UDP relay task exited unexpectedly".into()))??;
    Ok((tx, handle))
}

#[async_trait]
impl ControlPlane for NebulaKernel {
    fn info(&self) -> KernelInfo {
        let state = self.state();
        let snap = self.shared.tracker.stats().snapshot();
        KernelInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode: state.router.mode(),
            uptime_secs: self.shared.started_at.elapsed().as_secs(),
            active_connections: snap.active_connections,
            upload_total: snap.upload_total,
            download_total: snap.download_total,
        }
    }

    fn config_json(&self) -> serde_json::Value {
        serde_json::to_value(&self.state().config).unwrap_or(serde_json::Value::Null)
    }

    fn clash_configs_json(&self) -> serde_json::Value {
        let state = self.state();
        let cfg = &state.config;
        let mut port = 0u16;
        let mut socks_port = 0u16;
        let mut mixed_port = 0u16;
        let mut redir_port = 0u16;
        let mut tproxy_port = 0u16;
        let mut tun_json = serde_json::json!({ "enable": false });

        for ib in &cfg.inbounds {
            match &ib.kind {
                InboundKind::Http { listen, .. } => port = listen.port(),
                InboundKind::Socks5 { listen, .. } => socks_port = listen.port(),
                InboundKind::Mixed { listen, .. } => mixed_port = listen.port(),
                InboundKind::Redirect { listen } => redir_port = listen.port(),
                InboundKind::Tproxy { listen, .. } => tproxy_port = listen.port(),
                InboundKind::Tun {
                    interface_name,
                    ipv4_cidr,
                    ipv6_cidr,
                    mtu,
                    auto_route,
                    strict_route,
                    stack,
                    dns_hijack,
                    auto_detect_interface,
                    route_exclude_address,
                } => {
                    tun_json = serde_json::json!({
                        "enable": true,
                        "device": interface_name,
                        "stack": stack,
                        "dns-hijack": dns_hijack,
                        "auto-route": auto_route,
                        "auto-detect-interface": auto_detect_interface,
                        "strict-route": strict_route,
                        "mtu": mtu,
                        "inet4-address": [ipv4_cidr.to_string()],
                        "inet6-address": ipv6_cidr.map(|v| vec![v.to_string()]).unwrap_or_default(),
                        "route-exclude-address": route_exclude_address.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
                    });
                }
                _ => {}
            }
        }
        let mode = match state.router.mode() {
            KernelMode::Rule => "rule",
            KernelMode::Global => "global",
            KernelMode::Direct => "direct",
        };
        let find_proc = match cfg.kernel.find_process_mode {
            nebula_config::FindProcessMode::Always => "always",
            nebula_config::FindProcessMode::Strict => "strict",
            nebula_config::FindProcessMode::Off => "off",
        };
        serde_json::json!({
            "port": port,
            "socks-port": socks_port,
            "redir-port": redir_port,
            "tproxy-port": tproxy_port,
            "mixed-port": mixed_port,
            "allow-lan": cfg.kernel.allow_lan,
            "bind-address": cfg.kernel.bind_address,
            "mode": mode,
            "log-level": cfg.logging.level,
            "ipv6": cfg.kernel.ipv6,
            "tcp-concurrent": cfg.kernel.tcp_concurrent,
            "unified-delay": cfg.kernel.unified_delay,
            "find-process-mode": find_proc,
            "geodata-mode": cfg.kernel.geodata_mode,
            "interface-name": cfg.kernel.interface_name.clone().unwrap_or_default(),
            "routing-mark": cfg.kernel.routing_mark.unwrap_or(0),
            "tun": tun_json,
            "sniffer": {
                "enable": cfg.sniffer.enabled,
                "parse-pure-ip": cfg.sniffer.parse_pure_ip,
                "override-destination": cfg.sniffer.override_destination,
            },
        })
    }

    fn validate_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>> {
        let home = self.shared.home_dir.read().clone();
        let (_cfg, report) =
            load_from_str_with_home(raw, format, home.as_deref(), |k| std::env::var(k).ok())?;
        Ok(report.warnings)
    }

    async fn reload_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>> {
        let home = self.shared.home_dir.read().clone();
        let (cfg, _report) =
            load_from_str_with_home(raw, format, home.as_deref(), |k| std::env::var(k).ok())?;
        self.reload(cfg)
    }

    async fn patch_config(&self, patch: PatchConfigRequest) -> Result<()> {
        let mode_only = patch.mode.is_some()
            && patch.port.is_none()
            && patch.socks_port.is_none()
            && patch.mixed_port.is_none()
            && patch.redir_port.is_none()
            && patch.tproxy_port.is_none()
            && patch.allow_lan.is_none()
            && patch.bind_address.is_none()
            && patch.log_level.is_none()
            && patch.ipv6.is_none()
            && patch.tcp_concurrent.is_none()
            && patch.unified_delay.is_none()
            && patch.find_process_mode.is_none()
            && patch.tun.is_none()
            && patch.sniffer.is_none()
            && patch.interface_name.is_none()
            && patch.routing_mark.is_none();
        if mode_only {
            let m = patch.mode.as_deref().unwrap_or("rule");
            let mode = match m.to_ascii_lowercase().as_str() {
                "global" => KernelMode::Global,
                "direct" => KernelMode::Direct,
                "rule" => KernelMode::Rule,
                other => return Err(NebulaError::Validation(format!("unknown mode: {other}"))),
            };
            self.set_mode(mode);
            return Ok(());
        }

        let cur = self.state();
        let mut cfg = cur.config.clone();
        cfg.kernel.mode = cur.router.mode();
        let mut need_reconcile = false;
        let mut bind_changed = false;

        if let Some(m) = patch.mode {
            let mode = match m.to_ascii_lowercase().as_str() {
                "global" => KernelMode::Global,
                "direct" => KernelMode::Direct,
                "rule" => KernelMode::Rule,
                other => return Err(NebulaError::Validation(format!("unknown mode: {other}"))),
            };
            cfg.kernel.mode = mode;
            self.set_mode(mode);
        }
        if let Some(v) = patch.allow_lan {
            cfg.kernel.allow_lan = v;
            bind_changed = true;
            need_reconcile = true;
        }
        if let Some(b) = patch.bind_address {
            cfg.kernel.bind_address = b;
            bind_changed = true;
            need_reconcile = true;
        }
        if let Some(lvl) = patch.log_level {
            cfg.logging.level = lvl;
        }
        if let Some(v) = patch.ipv6 {
            cfg.kernel.ipv6 = v;
        }
        if let Some(v) = patch.tcp_concurrent {
            cfg.kernel.tcp_concurrent = v;
        }
        if let Some(v) = patch.unified_delay {
            cfg.kernel.unified_delay = v;
        }
        if let Some(fpm) = patch.find_process_mode {
            cfg.kernel.find_process_mode = match fpm.to_ascii_lowercase().as_str() {
                "always" => nebula_config::FindProcessMode::Always,
                "off" => nebula_config::FindProcessMode::Off,
                _ => nebula_config::FindProcessMode::Strict,
            };
        }
        if let Some(iface) = patch.interface_name {
            cfg.kernel.interface_name = (!iface.is_empty()).then_some(iface);
        }
        if let Some(mark) = patch.routing_mark {
            cfg.kernel.routing_mark = (mark > 0).then_some(mark);
        }

        let bind_ip: std::net::IpAddr = if !cfg.kernel.allow_lan {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else if cfg.kernel.bind_address.trim() == "*" || cfg.kernel.bind_address.trim().is_empty()
        {
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        } else {
            cfg.kernel
                .bind_address
                .trim()
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        };

        if bind_changed {
            for ib in &mut cfg.inbounds {
                match &mut ib.kind {
                    InboundKind::Http { listen, .. }
                    | InboundKind::Socks5 { listen, .. }
                    | InboundKind::Mixed { listen, .. }
                    | InboundKind::Redirect { listen }
                    | InboundKind::Tproxy { listen, .. } => {
                        listen.set_ip(bind_ip);
                    }
                    _ => {}
                }
            }
        }

        let mut upsert_port = |kind_tag: &str, new_port: Option<u16>| {
            let Some(p) = new_port else { return };
            need_reconcile = true;
            cfg.inbounds.retain(|ib| {
                !matches!(
                    (kind_tag, &ib.kind),
                    ("http", InboundKind::Http { .. })
                        | ("socks5", InboundKind::Socks5 { .. })
                        | ("mixed", InboundKind::Mixed { .. })
                        | ("redir", InboundKind::Redirect { .. })
                        | ("tproxy", InboundKind::Tproxy { .. })
                )
            });
            if p == 0 {
                return;
            }
            let addr = SocketAddr::new(bind_ip, p);
            let users = cfg.kernel.authentication.clone();
            let kind = match kind_tag {
                "http" => InboundKind::Http { listen: addr, users },
                "socks5" => InboundKind::Socks5 {
                    listen: addr,
                    users,
                    udp: true,
                },
                "mixed" => InboundKind::Mixed {
                    listen: addr,
                    users,
                    udp: true,
                },
                "redir" => InboundKind::Redirect { listen: addr },
                _ => InboundKind::Tproxy {
                    listen: addr,
                    udp: true,
                },
            };
            cfg.inbounds.push(nebula_config::InboundConfig {
                tag: format!("{kind_tag}-in"),
                kind,
            });
        };
        upsert_port("http", patch.port);
        upsert_port("socks5", patch.socks_port);
        upsert_port("mixed", patch.mixed_port);
        upsert_port("redir", patch.redir_port);
        upsert_port("tproxy", patch.tproxy_port);

        if let Some(tun_val) = patch.tun
            && let Some(obj) = tun_val.as_object()
        {
            need_reconcile = true;
            let enable = obj
                .get("enable")
                .and_then(|v| v.as_bool())
                .unwrap_or_else(|| {
                    cfg.inbounds
                        .iter()
                        .any(|ib| matches!(ib.kind, InboundKind::Tun { .. }))
                });
            cfg.inbounds
                .retain(|ib| !matches!(ib.kind, InboundKind::Tun { .. }));
            if enable {
                let device = obj
                    .get("device")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Mihomo")
                    .to_string();
                let stack = obj
                    .get("stack")
                    .and_then(|v| v.as_str())
                    .unwrap_or("system")
                    .to_string();
                let mtu = obj
                    .get("mtu")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1500)
                    .clamp(576, 65535) as u16;
                let auto_route = obj
                    .get("auto-route")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let strict_route = obj
                    .get("strict-route")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                cfg.inbounds.push(nebula_config::InboundConfig {
                    tag: "tun-in".into(),
                    kind: InboundKind::Tun {
                        interface_name: device,
                        ipv4_cidr: "198.18.0.1/30".parse().unwrap(),
                        ipv6_cidr: None,
                        mtu,
                        auto_route,
                        strict_route,
                        stack,
                        dns_hijack: vec!["any:53".into()],
                        auto_detect_interface: true,
                        route_exclude_address: Vec::new(),
                    },
                });
            }
        }

        if let Some(sn_val) = patch.sniffer
            && let Some(obj) = sn_val.as_object()
            && let Some(en) = obj.get("enable").and_then(|v| v.as_bool())
        {
            cfg.sniffer.enabled = en;
        }

        if need_reconcile {
            self.reload_and_reconcile(cfg).await?;
        } else {
            self.reload(cfg)?;
        }
        Ok(())
    }

    async fn reload_from_path_or_payload(
        &self,
        path: Option<&str>,
        payload: Option<&str>,
        force: bool,
    ) -> Result<Vec<String>> {
        let home = self.shared.home_dir.read().clone();
        let cur_path_opt = self.shared.config_path.read().clone();
        let (mut cfg, report) = if let Some(raw) = payload
            && !raw.trim().is_empty()
        {
            load_from_str_with_home(raw, ConfigFormat::Yaml, home.as_deref(), |k| {
                std::env::var(k).ok()
            })?
        } else if let Some(p) = path.filter(|s| !s.trim().is_empty()) {
            let pb = std::path::PathBuf::from(p);
            let meta = tokio::fs::metadata(&pb).await?;
            if !meta.is_file() || meta.len() > MAX_CONFIG_FILE_BYTES {
                return Err(NebulaError::Config(
                    "config path must be a regular file <= 16 MiB".into(),
                ));
            }
            let pb_c = pb.clone();
            let res = tokio::task::spawn_blocking(move || {
                load_from_file_with_home(&pb_c, home.as_deref())
            })
            .await
            .map_err(|e| NebulaError::Config(format!("config load task failed: {e}")))??;
            *self.shared.config_path.write() = Some(pb);
            res
        } else if let Some(cur_path) = cur_path_opt {
            let meta = tokio::fs::metadata(&cur_path).await?;
            if !meta.is_file() || meta.len() > MAX_CONFIG_FILE_BYTES {
                return Err(NebulaError::Config(
                    "config path must be a regular file <= 16 MiB".into(),
                ));
            }
            tokio::task::spawn_blocking(move || {
                load_from_file_with_home(&cur_path, home.as_deref())
            })
            .await
            .map_err(|e| NebulaError::Config(format!("config load task failed: {e}")))??
        } else {
            return Err(NebulaError::Config(
                "PUT /configs requires either 'path' or 'payload'".into(),
            ));
        };

        if !force {
            // Preserve active API endpoint settings unless force=true.
            let prev_api = self.state().config.api.clone();
            cfg.api = prev_api;
        }
        self.reload_and_reconcile(cfg).await?;
        Ok(report.warnings)
    }

    fn list_outbounds(&self) -> Vec<OutboundInfo> {
        let state = self.state();
        let hist_map = self.shared.delay_history.read();
        let mut list: Vec<OutboundInfo> = state
            .outbounds
            .values()
            .map(|o| {
                let hist = hist_map.get(o.tag()).cloned().unwrap_or_default();
                let alive = hist.last().is_none_or(|(_, d)| *d > 0);
                OutboundInfo {
                    tag: o.tag().to_string(),
                    kind: o.kind().to_string(),
                    supports_udp: o.supports_udp(),
                    history: hist,
                    alive,
                    tfo: false,
                    xudp: false,
                    mptcp: false,
                    smux: false,
                }
            })
            .collect();
        list.sort_by(|a, b| a.tag.cmp(&b.tag));
        list
    }

    fn list_groups(&self) -> Vec<GroupInfo> {
        let hist_map = self.shared.delay_history.read();
        self.state()
            .groups
            .iter()
            .map(|g| {
                let meta = g.group_meta();
                GroupInfo {
                    tag: g.tag().to_string(),
                    group_type: g.group_type().to_string(),
                    members: g.members(),
                    selected: g.selected(),
                    delays: g.last_delays(),
                    supports_udp: g.supports_udp(),
                    hidden: meta.hidden,
                    icon: meta.icon,
                    test_url: meta.test_url,
                    fixed: g.fixed(),
                    history: hist_map.get(g.tag()).cloned().unwrap_or_default(),
                }
            })
            .collect()
    }

    fn select_group(&self, name: &str, member: &str) -> Result<()> {
        let state = self.state();
        let group = state
            .groups
            .iter()
            .find(|g| g.tag() == name)
            .ok_or_else(|| NebulaError::Validation(format!("group '{name}' not found")))?;
        let resolved_member = match member.to_ascii_uppercase().as_str() {
            "DIRECT" | "COMPATIBLE" | "PASS" => "direct",
            "REJECT" => "reject",
            "REJECT-DROP" | "REJECT_DROP" => "reject_drop",
            _ => member,
        };
        group.select(resolved_member)?;
        if let Some(sel_path) = &state.config.kernel.store_selected {
            let map = collect_selections(&state.groups);
            let _ = save_selections(sel_path, &map);
        }
        self.shared.log_bus.publish(
            "INFO",
            "group",
            format!("group '{name}' selected '{resolved_member}'"),
        );
        Ok(())
    }

    fn unfix_group(&self, name: &str) -> Result<()> {
        let state = self.state();
        let group = state
            .groups
            .iter()
            .find(|g| g.tag() == name)
            .ok_or_else(|| NebulaError::Validation(format!("group '{name}' not found")))?;
        group.unfix()
    }

    async fn test_group(
        &self,
        name: &str,
        url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<HashMap<String, Option<u64>>> {
        let state = self.state();
        let group = state
            .groups
            .iter()
            .find(|g| g.tag() == name)
            .cloned()
            .ok_or_else(|| NebulaError::Validation(format!("group '{name}' not found")))?;
        let _permit = self
            .shared
            .probe_semaphore
            .acquire()
            .await
            .map_err(|_| NebulaError::Closed("probe semaphore closed".into()))?;
        let results = group
            .test_all(url, Duration::from_millis(timeout_ms.clamp(100, 30_000)))
            .await;
        let now = chrono::Utc::now();
        let mut hist = self.shared.delay_history.write();
        for (tag, delay) in &results {
            let entry = hist.entry(tag.clone()).or_default();
            entry.push((now, delay.unwrap_or(0)));
            if entry.len() > 10 {
                entry.remove(0);
            }
        }
        Ok(results)
    }

    fn list_connections(&self) -> Vec<ConnectionSnapshot> {
        self.shared.tracker.snapshot_all()
    }

    fn close_connection(&self, id: ConnId) -> bool {
        self.shared.tracker.close(id)
    }

    fn close_all_connections(&self) -> usize {
        self.shared.tracker.close_all()
    }

    fn list_rules(&self) -> Vec<RuleSummary> {
        let cached_rs = self.shared.cached_rule_sets.read();
        self.state()
            .config
            .rules
            .iter()
            .enumerate()
            .map(|(index, r)| {
                let (rt, rp) = r.matcher.clash_type_and_payload();
                let size = match &r.matcher {
                    nebula_config::RuleMatcher::RuleSet(tag) => cached_rs
                        .get(tag)
                        .map(|rs| rs.rule_count as i64)
                        .unwrap_or(-1),
                    _ => -1,
                };
                RuleSummary {
                    index,
                    matcher: r.matcher.to_string(),
                    rule_type: rt.to_string(),
                    payload: rp,
                    action: match &r.action {
                        RuleAction::Direct => "DIRECT".into(),
                        RuleAction::Reject => "REJECT".into(),
                        RuleAction::RejectDrop => "REJECT-DROP".into(),
                        RuleAction::Pass => "PASS".into(),
                        other => other.to_string(),
                    },
                    no_resolve: r.no_resolve,
                    size,
                }
            })
            .collect()
    }

    async fn explain_rule(&self, query: ExplainQuery) -> Result<RouteDecision> {
        let state = self.state();
        let dns_ref: &dyn DnsResolver = state.dns.as_ref();
        state.router.explain(&query, Some(dns_ref)).await
    }

    async fn dns_query(&self, name: &str, rtype: &str) -> Result<Vec<String>> {
        let state = self.state();
        let strategy = match rtype.to_ascii_uppercase().as_str() {
            "AAAA" => ResolveStrategy::Ipv6Only,
            "A" => ResolveStrategy::Ipv4Only,
            _ => ResolveStrategy::DualStack,
        };
        let ips = state.dns.resolve_ips(name, strategy).await?;
        Ok(ips.into_iter().map(|ip| ip.to_string()).collect())
    }

    async fn clash_dns_query(&self, name: &str, rtype: &str) -> Result<serde_json::Value> {
        let answers = self.dns_query(name, rtype).await?;
        let rr_type = match rtype.to_ascii_uppercase().as_str() {
            "AAAA" => 28u16,
            _ => 1u16,
        };
        let ans_json: Vec<serde_json::Value> = answers
            .into_iter()
            .map(|ip| {
                serde_json::json!({
                    "name": format!("{}.", name.trim_end_matches('.')),
                    "type": rr_type,
                    "TTL": 60,
                    "data": ip,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "Status": 0,
            "TC": false,
            "RD": true,
            "RA": true,
            "AD": false,
            "CD": false,
            "Question": [{ "name": name, "type": rr_type }],
            "Answer": ans_json,
        }))
    }

    fn dns_flush(&self) {
        self.state().dns.flush_cache();
        self.shared.log_bus.publish("INFO", "dns", "cache flushed");
    }

    fn dns_flush_fakeip(&self) {
        self.state().dns.flush_fake_ip();
        self.shared
            .log_bus
            .publish("INFO", "dns", "fake-ip pool flushed");
    }

    fn set_mode(&self, mode: KernelMode) {
        self.state().router.set_mode(mode);
        self.shared
            .log_bus
            .publish("INFO", "router", format!("mode switched to {mode:?}"));
    }

    async fn test_outbound(
        &self,
        tag: &str,
        url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Option<u64>> {
        let state = self.state();
        let lookup = match tag.to_ascii_uppercase().as_str() {
            "DIRECT" | "COMPATIBLE" | "PASS" => "direct",
            "REJECT" => "reject",
            "REJECT-DROP" | "REJECT_DROP" => "reject_drop",
            _ => tag,
        };
        let ob = state
            .outbounds
            .get(lookup)
            .cloned()
            .ok_or_else(|| NebulaError::Validation(format!("outbound '{tag}' not found")))?;
        let target_url = url.unwrap_or("https://www.gstatic.com/generate_204");
        let _permit = self
            .shared
            .probe_semaphore
            .acquire()
            .await
            .map_err(|_| NebulaError::Closed("probe semaphore closed".into()))?;
        let res = probe_outbound_http_delay(
            &ob,
            target_url,
            Duration::from_millis(timeout_ms.clamp(100, 30_000)),
        )
        .await;
        let now = chrono::Utc::now();
        let mut hist = self.shared.delay_history.write();
        let entry = hist.entry(ob.tag().to_string()).or_default();
        entry.push((now, res.unwrap_or(0)));
        if entry.len() > 10 {
            entry.remove(0);
        }
        Ok(res)
    }

    fn list_providers(&self) -> Vec<ProviderInfo> {
        let cfg = &self.state().config;
        let stats = self.shared.provider_stats.read();
        let p_proxies = self.shared.provider_proxies.read();
        let mut out = Vec::new();
        for p in &cfg.providers.proxies {
            let (count, ts) = stats.get(&p.tag).copied().unwrap_or((0, 0));
            let (proxies, sub_info) = p_proxies
                .get(&p.tag)
                .cloned()
                .unwrap_or_else(|| (Vec::new(), None));
            out.push(ProviderInfo {
                tag: p.tag.clone(),
                kind: "proxy".into(),
                source: p.source.clone(),
                count,
                last_updated_unix: (ts > 0).then_some(ts),
                behavior: None,
                format: Some("yaml".into()),
                proxies,
                subscription_info: sub_info,
            });
        }
        for p in &cfg.providers.rules {
            let (count, ts) = stats.get(&p.tag).copied().unwrap_or((0, 0));
            let behavior = match p.behavior {
                RuleSetBehavior::Domain => "domain",
                RuleSetBehavior::IpCidr => "ipcidr",
                RuleSetBehavior::Mixed => "classical",
            };
            let format = match p.format {
                RuleSetFormat::Nrs => "nrs",
                RuleSetFormat::Text => "text",
                RuleSetFormat::Yaml => "yaml",
            };
            out.push(ProviderInfo {
                tag: p.tag.clone(),
                kind: "rule".into(),
                source: p.source.clone(),
                count,
                last_updated_unix: (ts > 0).then_some(ts),
                behavior: Some(behavior.into()),
                format: Some(format.into()),
                proxies: Vec::new(),
                subscription_info: None,
            });
        }
        out
    }

    fn memory_info(&self) -> MemoryInfo {
        let rss_bytes = read_linux_rss_bytes();
        let active = self.shared.tracker.stats_ref().active_connections() as usize;
        MemoryInfo {
            rss_bytes,
            active_connections: active,
        }
    }

    async fn refresh_providers(&self) -> Result<serde_json::Value> {
        let start_gen = self.shared.generation.load(Ordering::Acquire);
        let prev = self.state();
        let cur_cfg = prev.config.clone();
        let prev_mode = prev.router.mode();
        let saved_sel = collect_selections(&prev.groups);
        let now_unix = chrono::Utc::now().timestamp().max(0) as u64;

        let mut extra_outbounds = cur_cfg.outbounds.clone();
        let mut provider_members: HashMap<String, Vec<String>> = HashMap::new();
        let mut next_stats: HashMap<String, (usize, u64)> = HashMap::new();
        let mut next_proxies: ProviderProxiesCache = HashMap::new();
        let mut next_cached_obs: HashMap<String, Vec<OutboundConfig>> = HashMap::new();
        let mut next_cached_rs: HashMap<String, Arc<CompiledRuleSet>> = HashMap::new();
        let mut proxy_loaded = 0usize;
        for prov in &cur_cfg.providers.proxies {
            match load_proxy_provider_with_meta(prov).await {
                Ok((list, sub_info)) => {
                    let filter_re = prov.filter.as_deref().and_then(|p| Regex::new(p).ok());
                    let excl_re = prov.exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
                    let filtered: Vec<OutboundConfig> = list
                        .into_iter()
                        .filter(|o| {
                            filter_re.as_ref().is_none_or(|re| re.is_match(&o.tag))
                                && excl_re.as_ref().is_none_or(|re| !re.is_match(&o.tag))
                        })
                        .collect();
                    let tags: Vec<String> = filtered.iter().map(|o| o.tag.clone()).collect();
                    let infos: Vec<OutboundInfo> = filtered
                        .iter()
                        .map(|o| OutboundInfo {
                            tag: o.tag.clone(),
                            kind: outbound_kind_str(&o.kind).to_string(),
                            supports_udp: o.common.udp,
                            history: Vec::new(),
                            alive: true,
                            tfo: false,
                            xudp: false,
                            mptcp: false,
                            smux: o.common.mux.as_ref().is_some_and(|m| m.enabled),
                        })
                        .collect();
                    let cnt = tags.len();
                    proxy_loaded += cnt;
                    next_stats.insert(prov.tag.clone(), (cnt, now_unix));
                    next_proxies.insert(prov.tag.clone(), (infos, sub_info));
                    next_cached_obs.insert(prov.tag.clone(), filtered.clone());
                    provider_members.insert(prov.tag.clone(), tags);
                    extra_outbounds.extend(filtered);
                }
                Err(e) => {
                    self.shared.log_bus.publish(
                        "WARN",
                        "provider",
                        format!("proxy provider '{}' failed: {e}", prov.tag),
                    );
                }
            }
        }

        let mut groups_cfg = cur_cfg.groups.clone();
        for g in &mut groups_cfg {
            let filter = g.filter_regex.as_deref().and_then(|p| Regex::new(p).ok());
            let excl = g.exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
            for ptag in &g.providers {
                if let Some(names) = provider_members.get(ptag) {
                    for name in names {
                        let keep = filter.as_ref().is_none_or(|re| re.is_match(name))
                            && excl.as_ref().is_none_or(|re| !re.is_match(name));
                        if keep && !g.members.contains(name) {
                            g.members.push(name.clone());
                        }
                    }
                }
            }
        }

        let mut rule_sets = load_local_rule_sets(&cur_cfg)?;
        let mut rules_loaded = 0usize;
        for prov in &cur_cfg.providers.rules {
            match load_rule_provider(prov).await {
                Ok(compiled) => {
                    let count = compiled.rule_count;
                    let arc_rs = Arc::new(compiled);
                    rule_sets.insert(prov.tag.clone(), Arc::clone(&arc_rs));
                    next_cached_rs.insert(prov.tag.clone(), arc_rs);
                    next_stats.insert(prov.tag.clone(), (count, now_unix));
                    rules_loaded += 1;
                }
                Err(e) => {
                    self.shared.log_bus.publish(
                        "WARN",
                        "provider",
                        format!("rule provider '{}' failed: {e}", prov.tag),
                    );
                }
            }
        }

        let _guard = self.shared.update_lock.lock();
        if self.shared.generation.load(Ordering::Acquire) != start_gen
            || !Arc::ptr_eq(&prev, &self.state())
        {
            return Ok(serde_json::json!({
                "refreshed": false,
                "reason": "superseded_by_reload",
            }));
        }

        let (geoip, geosite) = load_geodata(&cur_cfg);
        let geoip_fn: Option<GeoIpLookupFn> = geoip.as_ref().map(|db| {
            let db_c = Arc::clone(db);
            Arc::new(move |ip| db_c.lookup_country(ip)) as GeoIpLookupFn
        });
        let next_dns = NebulaDnsResolver::from_config_with_shared(
            &cur_cfg.dns,
            None,
            geoip_fn,
            cur_cfg.kernel.ipv6,
            Some(prev.dns.fake_ip_pool()),
            Some(prev.dns.cache()),
        )?;
        let dns_trait: Arc<dyn DnsResolver> = next_dns.clone();

        let late_slot: OutboundMapSlot = Arc::new(RwLock::new(std::sync::Weak::new()));
        let mut out_registry = OutboundRegistry::build_with_late_slot(
            &extra_outbounds,
            Arc::clone(&dns_trait),
            cur_cfg.kernel.tcp_concurrent,
            Arc::clone(&late_slot),
        )?;
        let groups = build_groups(&groups_cfg, out_registry.as_map_mut())?;
        apply_saved_selections(&groups, &saved_sel);
        let outbounds = Arc::new(out_registry.into_map());
        let router = CompiledRouter::compile(&cur_cfg, rule_sets, geoip, geosite)?;
        router.set_mode(prev_mode);

        // Attach Weak outbound references only on the new resolver snapshot after all builds succeed.
        let weak_for_late = Arc::downgrade(&outbounds);
        let weak_for_dns = Arc::downgrade(&outbounds);
        *late_slot.write() = weak_for_late;
        next_dns.attach_outbounds(Arc::new(move |tag: &str| {
            weak_for_dns.upgrade().and_then(|map| map.get(tag).cloned())
        }));

        // Commit fetched provider caches only after all builds succeed and generation still matches.
        if !next_stats.is_empty() {
            self.shared.provider_stats.write().extend(next_stats);
        }
        if !next_proxies.is_empty() {
            self.shared.provider_proxies.write().extend(next_proxies);
        }
        if !next_cached_obs.is_empty() {
            self.shared
                .cached_provider_outbounds
                .write()
                .extend(next_cached_obs);
        }
        if !next_cached_rs.is_empty() {
            self.shared.cached_rule_sets.write().extend(next_cached_rs);
        }

        let next = RuntimeState {
            config: cur_cfg,
            dns: Arc::clone(&next_dns),
            sniffer: Sniffer::new(prev.config.sniffer.clone()),
            router,
            outbounds,
            groups,
        };
        self.shared.state.store(Arc::new(next));
        self.shared.dns_slot.store(next_dns);
        self.shared.generation.fetch_add(1, Ordering::AcqRel);
        self.shared.log_bus.publish(
            "INFO",
            "provider",
            format!("providers refreshed (proxies={proxy_loaded}, rules={rules_loaded})"),
        );

        Ok(serde_json::json!({
            "refreshed": true,
            "proxies_loaded": proxy_loaded,
            "rule_sets_loaded": rules_loaded,
        }))
    }

    async fn refresh_proxy_provider(&self, name: &str) -> Result<()> {
        let cfg = self.state().config.clone();
        let prov = cfg
            .providers
            .proxies
            .iter()
            .find(|p| p.tag == name)
            .cloned()
            .ok_or_else(|| NebulaError::Validation(format!("proxy provider '{name}' not found")))?;
        let (list, sub_info) = load_proxy_provider_with_meta(&prov).await?;
        let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
        let filter_re = prov.filter.as_deref().and_then(|p| Regex::new(p).ok());
        let excl_re = prov.exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
        let filtered: Vec<OutboundConfig> = list
            .into_iter()
            .filter(|o| {
                filter_re.as_ref().is_none_or(|re| re.is_match(&o.tag))
                    && excl_re.as_ref().is_none_or(|re| !re.is_match(&o.tag))
            })
            .collect();
        let infos: Vec<OutboundInfo> = filtered
            .iter()
            .map(|o| OutboundInfo {
                tag: o.tag.clone(),
                kind: outbound_kind_str(&o.kind).to_string(),
                supports_udp: o.common.udp,
                history: Vec::new(),
                alive: true,
                tfo: false,
                xudp: false,
                mptcp: false,
                smux: o.common.mux.as_ref().is_some_and(|m| m.enabled),
            })
            .collect();
        let cnt = infos.len();
        self.shared
            .provider_stats
            .write()
            .insert(prov.tag.clone(), (cnt, now_unix));
        self.shared
            .provider_proxies
            .write()
            .insert(prov.tag.clone(), (infos, sub_info));
        self.shared
            .cached_provider_outbounds
            .write()
            .insert(prov.tag.clone(), filtered);
        let _ = self.reload(cfg)?;
        Ok(())
    }

    async fn refresh_rule_provider(&self, name: &str) -> Result<()> {
        let cfg = self.state().config.clone();
        let prov = cfg
            .providers
            .rules
            .iter()
            .find(|p| p.tag == name)
            .cloned()
            .ok_or_else(|| NebulaError::Validation(format!("rule provider '{name}' not found")))?;
        let compiled = load_rule_provider(&prov).await?;
        let count = compiled.rule_count;
        let now_unix = chrono::Utc::now().timestamp().max(0) as u64;
        self.shared
            .cached_rule_sets
            .write()
            .insert(prov.tag.clone(), Arc::new(compiled));
        self.shared
            .provider_stats
            .write()
            .insert(prov.tag.clone(), (count, now_unix));
        let _ = self.reload(cfg)?;
        Ok(())
    }

    async fn healthcheck_proxy_provider(
        &self,
        name: &str,
        url: Option<&str>,
        timeout_ms: u64,
    ) -> Result<()> {
        let tags: Vec<String> = self
            .shared
            .provider_proxies
            .read()
            .get(name)
            .map(|(list, _)| list.iter().map(|o| o.tag.clone()).collect())
            .ok_or_else(|| NebulaError::Validation(format!("proxy provider '{name}' not found")))?;
        let wait = Duration::from_millis(timeout_ms.clamp(100, 30_000));
        let target_url = url.unwrap_or("https://www.gstatic.com/generate_204");
        let state = self.state();
        let sem = Arc::clone(&self.shared.probe_semaphore);
        let mut iter = tags.into_iter().filter_map(|tag| {
            state.outbounds.get(&tag).cloned().map(|ob| (tag, ob))
        });
        let mut futs = FuturesUnordered::new();
        let spawn_probe = |tag: String, ob: Arc<dyn Outbound>, sem: Arc<tokio::sync::Semaphore>| {
            let url_s = target_url.to_string();
            async move {
                let Ok(_permit) = sem.acquire().await else {
                    return (tag, None);
                };
                let d = probe_outbound_http_delay(&ob, &url_s, wait).await;
                (tag, d)
            }
        };
        for _ in 0..MAX_CONCURRENT_HEALTHCHECK_PROBES {
            let Some((tag, ob)) = iter.next() else {
                break;
            };
            futs.push(spawn_probe(tag, ob, Arc::clone(&sem)));
        }
        let now = chrono::Utc::now();
        while let Some((tag, d)) = futs.next().await {
            let mut hist = self.shared.delay_history.write();
            let entry = hist.entry(tag).or_default();
            entry.push((now, d.unwrap_or(0)));
            if entry.len() > 10 {
                entry.remove(0);
            }
            drop(hist);
            if let Some((next_tag, next_ob)) = iter.next() {
                futs.push(spawn_probe(next_tag, next_ob, Arc::clone(&sem)));
            }
        }
        Ok(())
    }

    async fn restart(&self) -> Result<()> {
        self.shared.tracker.close_all();
        let cur_path = self.shared.config_path.read().clone();
        let home = self.shared.home_dir.read().clone();
        let cfg = if let Some(p) = cur_path {
            load_from_file_with_home(&p, home.as_deref())?.0
        } else {
            self.state().config.clone()
        };
        self.reload_and_reconcile(cfg).await?;
        Ok(())
    }

    async fn update_geodata(&self) -> Result<serde_json::Value> {
        let start_gen = self.shared.generation.load(Ordering::Acquire);
        let prev = self.state();
        let cfg = prev.config.clone();
        let geo_dir = cfg
            .kernel
            .geodata_dir
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from("geodata"));
        let summary = nebula_provider::update_geodata(&geo_dir, &cfg.kernel.geodata).await?;
        if summary.geoip_updated || summary.geosite_updated {
            let applied = self.apply_geodata_if_current(start_gen, &prev, geo_dir, &summary)?;
            if !applied {
                return Ok(serde_json::json!({
                    "applied": false,
                    "reason": "superseded_by_reload",
                    "summary": summary,
                }));
            }
        }
        Ok(serde_json::to_value(summary).unwrap_or(serde_json::Value::Null))
    }

    fn tracker(&self) -> Arc<ConnTracker> {
        Arc::clone(&self.shared.tracker)
    }

    fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.shared.log_bus.subscribe()
    }
}

fn outbound_kind_str(kind: &nebula_config::OutboundKind) -> &'static str {
    match kind {
        nebula_config::OutboundKind::Direct => "direct",
        nebula_config::OutboundKind::Reject => "reject",
        nebula_config::OutboundKind::RejectDrop => "reject_drop",
        nebula_config::OutboundKind::Dns => "dns",
        nebula_config::OutboundKind::Socks5 { .. } => "socks5",
        nebula_config::OutboundKind::Http { .. } => "http",
        nebula_config::OutboundKind::Shadowsocks { .. } => "shadowsocks",
        nebula_config::OutboundKind::Trojan { .. } => "trojan",
        nebula_config::OutboundKind::Vmess { .. } => "vmess",
        nebula_config::OutboundKind::Vless { .. } => "vless",
        nebula_config::OutboundKind::Hysteria2 { .. } => "hysteria2",
        nebula_config::OutboundKind::Tuic { .. } => "tuic",
        nebula_config::OutboundKind::WireGuard { .. } => "wireguard",
        nebula_config::OutboundKind::Ssh { .. } => "ssh",
        nebula_config::OutboundKind::AnyTls { .. } => "anytls",
        nebula_config::OutboundKind::Snell { .. } => "snell",
        nebula_config::OutboundKind::Mieru { .. } => "mieru",
    }
}

fn collect_selections(groups: &[Arc<dyn ProxyGroup>]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for g in groups {
        if g.group_type() == "selector"
            && let Some(sel) = g.selected()
        {
            map.insert(g.tag().to_string(), sel);
        }
    }
    map
}

fn apply_saved_selections(groups: &[Arc<dyn ProxyGroup>], saved: &HashMap<String, String>) {
    for g in groups {
        if g.group_type() == "selector"
            && let Some(member) = saved.get(g.tag())
        {
            let _ = g.select(member);
        }
    }
}

fn save_selections(path: &std::path::Path, map: &HashMap<String, String>) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let payload = serde_json::to_vec(map)
        .map_err(|e| NebulaError::Config(format!("failed to encode selector state: {e}")))?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, payload)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn read_linux_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        static CACHED_MS: AtomicU64 = AtomicU64::new(0);
        static CACHED_RSS: AtomicU64 = AtomicU64::new(0);

        let epoch = EPOCH.get_or_init(Instant::now);
        let now_ms = epoch.elapsed().as_millis() as u64;
        let last_ms = CACHED_MS.load(Ordering::Relaxed);
        if last_ms != 0 && now_ms.saturating_sub(last_ms) < 250 {
            return CACHED_RSS.load(Ordering::Relaxed);
        }

        let mut buf = [0u8; 2048];
        if let Ok(mut f) = std::fs::File::open("/proc/self/status")
            && let Ok(n) = f.read(&mut buf)
            && let Ok(text) = std::str::from_utf8(&buf[..n])
        {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kb_str) = rest.split_whitespace().next()
                    && let Ok(kb) = kb_str.parse::<u64>()
                {
                    let bytes = kb * 1024;
                    CACHED_RSS.store(bytes, Ordering::Relaxed);
                    CACHED_MS.store(now_ms.max(1), Ordering::Relaxed);
                    return bytes;
                }
            }
        }
        CACHED_RSS.load(Ordering::Relaxed)
    }
    #[cfg(not(target_os = "linux"))]
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use nebula_core::Packet;
    use nebula_inbound::TproxyUdpPacketConn;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn rejected_udp_does_not_exhaust_connection_limit() {
        let mut cfg = NebulaConfig::default();
        cfg.dns.enabled = false;
        cfg.kernel.max_connections = 1;
        cfg.rules
            .push(nebula_config::parse_shorthand_rule("match_all -> reject").unwrap());
        let kernel = NebulaKernel::start(cfg).await.unwrap();
        let handler = KernelSessionHandler {
            shared: Arc::clone(&kernel.shared),
        };
        let src = "127.0.0.1:17000".parse().unwrap();
        let dst: TargetAddr = "127.0.0.1:17001".parse().unwrap();
        for _ in 0..2 {
            let (tx, rx) = mpsc::channel(1);
            tx.send(Packet {
                src: None,
                dst: dst.clone(),
                payload: bytes::Bytes::from_static(b"test"),
            })
            .await
            .unwrap();
            let client = TproxyUdpPacketConn::new(src, rx, Arc::new(|_, _, _| Ok(())));
            let meta = SessionMetadata::new("in", "tproxy", Network::Udp, src, dst.clone());
            let result = handler.handle_udp(Box::new(client), meta).await;
            assert!(
                matches!(result, Err(NebulaError::Rejected(_))),
                "{result:?}"
            );
            assert_eq!(kernel.shared.tracker.active_count(), 0);
        }
        kernel.shutdown();
    }

    #[tokio::test]
    async fn runtime_state_drop_breaks_all_reference_cycles() {
        let raw = r#"
rules = ["match_all -> direct"]

[kernel]
mode = "rule"

[dns]
enabled = false

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "chained"
type = "socks5"
server = "127.0.0.1"
port = 1080
dialer_proxy = "grp"

[[groups]]
tag = "grp"
type = "selector"
members = ["direct"]
"#;
        let (cfg, _) = load_from_str_with_home(raw, ConfigFormat::Toml, None, |_| None).unwrap();
        let mut refs = Vec::new();
        for _ in 0..10 {
            let s = Arc::new(RuntimeState::build(cfg.clone()).unwrap());
            refs.push((
                Arc::downgrade(&s),
                Arc::downgrade(&s.dns),
                Arc::downgrade(&s.outbounds),
                Arc::downgrade(&s.outbounds["direct"]),
                Arc::downgrade(&s.outbounds["dns"]),
                Arc::downgrade(&s.outbounds["chained"]),
            ));
        }
        for (idx, (state, dns, ob_map, direct, dns_ob, chained)) in refs.iter().enumerate() {
            assert!(state.upgrade().is_none(), "state {idx} leaked");
            assert!(dns.upgrade().is_none(), "dns {idx} leaked");
            assert!(ob_map.upgrade().is_none(), "outbounds map {idx} leaked");
            assert!(direct.upgrade().is_none(), "direct {idx} leaked");
            assert!(dns_ob.upgrade().is_none(), "dns outbound {idx} leaked");
            assert!(chained.upgrade().is_none(), "chained outbound {idx} leaked");
        }
    }

    #[tokio::test]
    async fn hot_reload_1000_times_releases_all_previous_states() {
        let mut cfg = NebulaConfig::default();
        cfg.dns.enabled = false;
        cfg.api.enabled = false;
        let kernel = NebulaKernel::start(cfg.clone()).await.unwrap();
        let mut weak_states = Vec::with_capacity(1000);
        let mut weak_dns = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let prev = kernel.state();
            weak_states.push(Arc::downgrade(&prev));
            weak_dns.push(Arc::downgrade(&prev.dns));
            drop(prev);
            kernel.reload(cfg.clone()).unwrap();
        }
        let alive_states = weak_states.iter().filter(|w| w.upgrade().is_some()).count();
        let alive_dns = weak_dns.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(alive_states, 0, "leaked {alive_states} RuntimeStates");
        assert_eq!(alive_dns, 0, "leaked {alive_dns} NebulaDnsResolvers");
        kernel.shutdown();
    }

    #[tokio::test]
    async fn hot_reload_preserves_fake_ip_mappings_with_and_without_persistence() {
        async fn query_a(resolver: &Arc<NebulaDnsResolver>, host: &str) -> std::net::Ipv4Addr {
            let mut pkt = vec![0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            for label in host.split('.') {
                pkt.push(label.len() as u8);
                pkt.extend_from_slice(label.as_bytes());
            }
            pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
            let resp = nebula_dns::handle_dns_query(resolver, &pkt).await.unwrap();
            assert!(resp.len() >= 16, "short DNS response: {}", resp.len());
            assert_eq!(&resp[0..2], &[0x42, 0x42]);
            assert_eq!(&resp[6..8], &[0x00, 0x01]);
            assert_eq!(&resp[resp.len() - 6..resp.len() - 4], &[0x00, 0x04]);
            let n = resp.len();
            std::net::Ipv4Addr::new(resp[n - 4], resp[n - 3], resp[n - 2], resp[n - 1])
        }

        for persist in [false, true] {
            let tmp_path = persist.then(|| {
                std::env::temp_dir().join(format!(
                    "nebula-fakeip-reload-{}-{}.json",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_nanos()
                ))
            });
            let mut cfg = NebulaConfig::default();
            cfg.api.enabled = false;
            cfg.dns.enabled = true;
            cfg.dns.listen = Some("127.0.0.1:0".parse().unwrap());
            cfg.dns.fake_ip.enabled = true;
            cfg.dns.fake_ip.pool_size = 1024;
            cfg.dns.fake_ip.persistence_path = tmp_path.clone();

            let kernel = NebulaKernel::start(cfg.clone()).await.unwrap();
            let alpha_before = query_a(&kernel.state().dns, "alpha.example").await;
            kernel.reload(cfg.clone()).unwrap();
            let beta_after = query_a(&kernel.state().dns, "beta.example").await;
            let alpha_after = query_a(&kernel.state().dns, "alpha.example").await;

            assert_eq!(alpha_after, alpha_before, "persist={persist}");
            assert_ne!(beta_after, alpha_before, "persist={persist}");
            if let Some(p) = &tmp_path {
                assert!(p.exists(), "expected persisted fake-ip file at {p:?}");
                let _ = std::fs::remove_file(p);
            }
            kernel.shutdown();
        }
    }

    #[tokio::test]
    async fn failed_reload_does_not_mutate_live_fake_ip_skip_domains() {
        let mut cfg = NebulaConfig::default();
        cfg.api.enabled = false;
        cfg.dns.enabled = true;
        cfg.dns.listen = Some("127.0.0.1:0".parse().unwrap());
        cfg.dns.fake_ip.enabled = true;
        cfg.dns.fake_ip.pool_size = 1024;
        cfg.dns.fake_ip.skip_domains = vec!["keep-skip.test".into()];

        let kernel = NebulaKernel::start(cfg.clone()).await.unwrap();
        let before_dns = Arc::clone(&kernel.state().dns);
        assert!(before_dns.should_skip_fake_ip("keep-skip.test"));
        assert!(!before_dns.should_skip_fake_ip("should-fake.test"));

        let mut bad_cfg = cfg.clone();
        bad_cfg.dns.fake_ip.skip_domains = vec!["should-fake.test".into()];
        bad_cfg.rules.push(nebula_config::RuleConfig {
            matcher: nebula_config::RuleMatcher::DomainRegex("[invalid".into()),
            action: RuleAction::Direct,
            no_resolve: false,
            comment: None,
        });
        assert!(kernel.reload(bad_cfg).is_err());

        let after_dns = Arc::clone(&kernel.state().dns);
        assert!(Arc::ptr_eq(&before_dns, &after_dns));
        assert!(after_dns.should_skip_fake_ip("keep-skip.test"));
        assert!(!after_dns.should_skip_fake_ip("should-fake.test"));
        kernel.shutdown();
    }

    #[tokio::test]
    async fn failed_provider_refresh_does_not_mutate_live_state() {
        let mut cfg = NebulaConfig::default();
        cfg.api.enabled = false;
        cfg.dns.enabled = false;
        cfg.providers.rules.push(nebula_config::RuleProviderConfig {
            tag: "missing-rs".into(),
            behavior: nebula_config::RuleSetBehavior::Domain,
            format: RuleSetFormat::Text,
            source: "/nonexistent/nebula-missing-ruleset.txt".into(),
            path: Some(std::path::PathBuf::from(
                "/nonexistent/nebula-missing-ruleset.txt",
            )),
            interval_secs: 3600,
            filter: None,
            exclude_filter: None,
            insecure_tls: false,
        });
        cfg.rules.push(nebula_config::RuleConfig {
            matcher: nebula_config::RuleMatcher::DomainRegex("[broken".into()),
            action: RuleAction::Direct,
            no_resolve: false,
            comment: None,
        });
        // Start with valid config first, then inject invalid rule directly into a state snapshot
        // by asserting refresh_providers leaves live `state` and `dns` pointers untouched on error.
        let mut ok_cfg = NebulaConfig::default();
        ok_cfg.api.enabled = false;
        ok_cfg.dns.enabled = false;
        ok_cfg.rules.push(nebula_config::RuleConfig {
            matcher: nebula_config::RuleMatcher::DomainSuffix("ok.test".into()),
            action: RuleAction::Direct,
            no_resolve: false,
            comment: None,
        });
        let kernel = NebulaKernel::start(ok_cfg).await.unwrap();
        let before = kernel.state();
        let before_dns = Arc::clone(&before.dns);
        // Simulate corrupted state rule config requiring recompile failure inside refresh_providers.
        let mut bad_state_cfg = before.config.clone();
        bad_state_cfg.rules.push(nebula_config::RuleConfig {
            matcher: nebula_config::RuleMatcher::DomainRegex("[broken".into()),
            action: RuleAction::Direct,
            no_resolve: false,
            comment: None,
        });
        let bad_state = RuntimeState {
            config: bad_state_cfg,
            dns: Arc::clone(&before.dns),
            sniffer: Sniffer::new(before.config.sniffer.clone()),
            router: CompiledRouter::compile(&before.config, HashMap::new(), None, None).unwrap(),
            outbounds: Arc::clone(&before.outbounds),
            groups: before.groups.clone(),
        };
        kernel.shared.state.store(Arc::new(bad_state));
        let cur = kernel.state();
        assert!(kernel.refresh_providers().await.is_err());
        assert!(Arc::ptr_eq(&cur, &kernel.state()));
        assert!(Arc::ptr_eq(&before_dns, &kernel.state().dns));
        kernel.shutdown();
    }

    #[tokio::test]
    async fn shared_runtime_prevents_api_reload_and_geodata_overwrite() {
        let mut cfg = NebulaConfig::default();
        cfg.api.enabled = false;
        cfg.dns.enabled = false;
        cfg.kernel.idle_timeout_secs = 300;
        let kernel = NebulaKernel::start(cfg.clone()).await.unwrap();
        // Separate handle simulating the Control API clone sharing the exact same SharedRuntime.
        let api_handle = NebulaKernel {
            shared: Arc::clone(&kernel.shared),
            bound: BoundAddresses::default(),
        };

        let start_gen = kernel.shared.generation.load(Ordering::Acquire);
        let prev_snap = kernel.state();

        let mut new_cfg = cfg.clone();
        new_cfg.kernel.idle_timeout_secs = 777;
        api_handle.reload(new_cfg).unwrap();
        assert_eq!(kernel.state().config.kernel.idle_timeout_secs, 777);

        let dummy_summary = nebula_provider::GeoUpdateSummary {
            dir: String::new(),
            geoip_updated: true,
            geoip_bytes: 1,
            geosite_updated: false,
            geosite_bytes: 0,
        };
        let applied = kernel
            .apply_geodata_if_current(
                start_gen,
                &prev_snap,
                std::path::PathBuf::from("geodata"),
                &dummy_summary,
            )
            .unwrap();
        assert!(
            !applied,
            "stale geodata snapshot must not overwrite newer API reload"
        );
        assert_eq!(kernel.state().config.kernel.idle_timeout_secs, 777);

        kernel.shutdown();
    }

    #[tokio::test]
    async fn large_ruleset_10k_hot_reload_releases_old_state() {
        let mut cfg = NebulaConfig::default();
        cfg.api.enabled = false;
        cfg.dns.enabled = false;
        for i in 0..10_000 {
            cfg.rules.push(nebula_config::RuleConfig {
                matcher: nebula_config::RuleMatcher::DomainSuffix(format!("r{i}.reload.test")),
                action: RuleAction::Direct,
                no_resolve: true,
                comment: None,
            });
        }
        let kernel = NebulaKernel::start(cfg.clone()).await.unwrap();
        let mut weaks = Vec::new();
        for _ in 0..10 {
            let prev = kernel.state();
            weaks.push(Arc::downgrade(&prev));
            drop(prev);
            kernel.reload(cfg.clone()).unwrap();
        }
        let alive = weaks.iter().filter(|w| w.upgrade().is_some()).count();
        assert_eq!(alive, 0, "expected all 10k-rule previous states released");
        kernel.shutdown();
    }

    #[tokio::test]
    async fn reload_prunes_removed_providers_and_delay_history() {
        let mut cfg = NebulaConfig::default();
        cfg.api.enabled = false;
        cfg.dns.enabled = false;
        let kernel = NebulaKernel::start(cfg.clone()).await.unwrap();

        kernel
            .shared
            .cached_provider_outbounds
            .write()
            .insert("stale-pp".into(), Vec::new());
        kernel
            .shared
            .provider_proxies
            .write()
            .insert("stale-pp".into(), (Vec::new(), None));
        kernel
            .shared
            .provider_stats
            .write()
            .insert("stale-pp".into(), (3, 123));
        let empty_rs = Arc::new(
            nebula_router::RuleSetSource::new(RuleSetKind::Domain)
                .compile()
                .unwrap(),
        );
        kernel
            .shared
            .cached_rule_sets
            .write()
            .insert("stale-rp".into(), empty_rs);
        kernel
            .shared
            .delay_history
            .write()
            .insert("removed-node".into(), vec![(chrono::Utc::now(), 42)]);
        kernel
            .shared
            .delay_history
            .write()
            .insert("direct".into(), vec![(chrono::Utc::now(), 5)]);

        kernel.reload(cfg).unwrap();

        assert!(
            !kernel
                .shared
                .cached_provider_outbounds
                .read()
                .contains_key("stale-pp")
        );
        assert!(
            !kernel
                .shared
                .provider_proxies
                .read()
                .contains_key("stale-pp")
        );
        assert!(
            !kernel
                .shared
                .provider_stats
                .read()
                .contains_key("stale-pp")
        );
        assert!(
            !kernel
                .shared
                .cached_rule_sets
                .read()
                .contains_key("stale-rp")
        );
        assert!(
            !kernel
                .shared
                .delay_history
                .read()
                .contains_key("removed-node")
        );
        assert!(kernel.shared.delay_history.read().contains_key("direct"));
        kernel.shutdown();
    }
}
