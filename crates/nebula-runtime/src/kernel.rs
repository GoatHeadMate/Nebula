//! Core runtime orchestrator wiring together DNS, sniffer, router, outbounds, groups,
//! inbounds, hot-reload, and the Axum control API.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use nebula_api::{
    ControlPlane, GroupInfo, KernelInfo, LogEntry, MemoryInfo, OutboundInfo, ProviderInfo,
    RuleSummary, build_router_with_compat,
};
use nebula_config::{
    ConfigFormat, InboundKind, KernelMode, NebulaConfig, RuleAction, RuleSetFormat, load_from_str,
};
use nebula_core::{
    ConnId, ConnTracker, ConnectionSnapshot, DnsResolver, NebulaError, Network, Outbound,
    PacketConn, ProxyStream, ResolveStrategy, Result, SessionMetadata, TargetAddr,
    copy_bidirectional_refs, copy_bidirectional_tcp,
};
use nebula_dns::{DnsServer, FakeIpPool, GeoIpLookupFn, NebulaDnsResolver};
use nebula_group::{ProxyGroup, build_groups, probe_outbound_http_delay, resolve_outbound_chain};
use nebula_inbound::{
    DnsInbound, HttpInbound, MixedInbound, RedirectInbound, SessionHandler, Socks5Inbound,
    TproxyInbound, TunnelInbound,
};
use nebula_outbound::OutboundRegistry;
use nebula_provider::{load_proxy_provider, load_rule_provider};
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

    /// Compiles a runtime snapshot optionally reusing a compatible [`FakeIpPool`].
    pub fn build_with_fake_ip(
        config: NebulaConfig,
        reusable_fake_ip: Option<Arc<FakeIpPool>>,
    ) -> Result<Self> {
        let (geoip, geosite) = load_geodata(&config);
        let geoip_fn: Option<GeoIpLookupFn> = geoip.as_ref().map(|db| {
            let db_c = Arc::clone(db);
            Arc::new(move |ip| db_c.lookup_country(ip)) as GeoIpLookupFn
        });
        let dns = NebulaDnsResolver::from_config_full(
            &config.dns,
            None,
            geoip_fn,
            config.kernel.ipv6,
            reusable_fake_ip,
        )?;
        let dns_trait: Arc<dyn DnsResolver> = dns.clone();

        let late_slot: OutboundMapSlot = Arc::new(RwLock::new(std::sync::Weak::new()));
        let mut out_registry = OutboundRegistry::build_with_late_slot(
            &config.outbounds,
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

        let rule_sets = load_local_rule_sets(&config)?;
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
            RuleAction::Direct => "direct",
            RuleAction::Reject => "reject",
            RuleAction::RejectDrop => "reject_drop",
            RuleAction::Dns => "dns",
            RuleAction::Outbound(tag) => tag.as_str(),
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
            RuleSetFormat::Text => {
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
}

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
    tracker: Arc<ConnTracker>,
    log_bus: Arc<LogBus>,
    started_at: Instant,
    cancel: CancellationToken,
}

/// Main Nebula proxy kernel runtime.
pub struct NebulaKernel {
    shared: Arc<SharedRuntime>,
    bound: BoundAddresses,
}

impl NebulaKernel {
    /// Validates configuration, builds runtime state, and starts all configured listeners.
    pub async fn start(config: NebulaConfig) -> Result<Arc<Self>> {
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
        let log_bus = Arc::new(LogBus::new_with_enabled(
            config.logging.ring_buffer_size,
            config.api.enabled,
        ));
        let cancel = CancellationToken::new();

        let shared = Arc::new(SharedRuntime {
            state: ArcSwap::from(Arc::clone(&initial_state)),
            dns_slot: Arc::clone(&dns_slot),
            update_lock: parking_lot::Mutex::new(()),
            generation: AtomicU64::new(0),
            provider_stats: RwLock::new(HashMap::new()),
            tracker: Arc::new(ConnTracker::new(512)),
            log_bus: Arc::clone(&log_bus),
            started_at: Instant::now(),
            cancel: cancel.clone(),
        });

        let api_kernel = Arc::new(Self {
            shared: Arc::clone(&shared),
            bound: BoundAddresses::default(),
        });

        let handler: Arc<dyn SessionHandler> = Arc::new(KernelSessionHandler {
            shared: Arc::clone(&shared),
        });

        let mut bound = BoundAddresses::default();

        // Start inbounds
        for ib in &config.inbounds {
            let tag = ib.tag.clone();
            let c = cancel.clone();
            match &ib.kind {
                InboundKind::Mixed { listen, users, udp } => {
                    let listener = TcpListener::bind(*listen).await?;
                    let addr = listener.local_addr()?;
                    bound.inbounds.insert(tag.clone(), addr);
                    let inbound =
                        MixedInbound::new(tag, addr, users.clone(), *udp, Arc::clone(&handler));
                    tokio::spawn(async move {
                        let _ = inbound.serve(listener, c).await;
                    });
                }
                InboundKind::Socks5 { listen, users, udp } => {
                    let listener = TcpListener::bind(*listen).await?;
                    let addr = listener.local_addr()?;
                    bound.inbounds.insert(tag.clone(), addr);
                    let inbound =
                        Socks5Inbound::new(tag, addr, users.clone(), *udp, Arc::clone(&handler));
                    tokio::spawn(async move {
                        let _ = inbound.serve(listener, c).await;
                    });
                }
                InboundKind::Http { listen, users } => {
                    let listener = TcpListener::bind(*listen).await?;
                    let addr = listener.local_addr()?;
                    bound.inbounds.insert(tag.clone(), addr);
                    let inbound = HttpInbound::new(tag, addr, users.clone(), Arc::clone(&handler));
                    tokio::spawn(async move {
                        let _ = inbound.serve(listener, c).await;
                    });
                }
                InboundKind::Tunnel {
                    listen,
                    target,
                    udp,
                } => {
                    let target_addr: TargetAddr = target.parse()?;
                    let tcp = TcpListener::bind(*listen).await?;
                    let addr = tcp.local_addr()?;
                    bound.inbounds.insert(tag.clone(), addr);
                    let udp_sock = if *udp {
                        Some(Arc::new(UdpSocket::bind(addr).await?))
                    } else {
                        None
                    };
                    let inbound =
                        TunnelInbound::new(tag, addr, target_addr, *udp, Arc::clone(&handler));
                    tokio::spawn(async move {
                        let _ = inbound.serve(tcp, udp_sock, c).await;
                    });
                }
                InboundKind::Dns { listen, enable_tcp } => {
                    let inbound =
                        DnsInbound::from_shared(tag, Arc::clone(&dns_slot), *listen, *enable_tcp);
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, c).await;
                    });
                }
                InboundKind::Tproxy { listen, udp } => {
                    let inbound = TproxyInbound::new(tag, *listen, *udp, Arc::clone(&handler));
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, c).await;
                    });
                }
                InboundKind::Redirect { listen } => {
                    let inbound = RedirectInbound::new(tag, *listen, Arc::clone(&handler));
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, c).await;
                    });
                }
                InboundKind::Tun {
                    interface_name,
                    ipv4_cidr,
                    ipv6_cidr,
                    mtu,
                    auto_route,
                    strict_route,
                } => {
                    let inbound = TunInbound::new(
                        tag,
                        interface_name.clone(),
                        *ipv4_cidr,
                        *ipv6_cidr,
                        *mtu,
                        *auto_route,
                        *strict_route,
                        Arc::clone(&handler),
                    );
                    tokio::spawn(async move {
                        let _ = nebula_core::Inbound::start(&inbound, c).await;
                    });
                }
            }
        }

        // Start built-in DNS server if configured
        if config.dns.enabled
            && let Some(listen) = config.dns.listen
        {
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
            let c = cancel.clone();
            tokio::spawn(async move {
                let _ = dns_srv.serve_sockets(udp, tcp, c).await;
            });
        }

        // Start control API if enabled
        if config.api.enabled {
            let listener = TcpListener::bind(config.api.listen).await?;
            let addr = listener.local_addr()?;
            bound.api = Some(addr);
            let app = build_router_with_compat(
                api_kernel.clone(),
                config.api.secret.clone(),
                config.api.enable_ws,
                config.api.clash_compat,
            );
            let c = cancel.clone();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        c.cancelled().await;
                    })
                    .await;
            });
        }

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
                let mut last_run: HashMap<String, Instant> = HashMap::new();
                loop {
                    tokio::select! {
                        _ = c.cancelled() => break,
                        _ = tick.tick() => {
                            let groups = k.state().groups.clone();
                            let now = Instant::now();
                            for g in groups {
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

    /// Atomically validates, builds, and swaps in a new [`NebulaConfig`].
    ///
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
        let next_state = RuntimeState::build_with_fake_ip(new_config, reuse_pool)?;
        apply_saved_selections(&next_state.groups, &saved_sel);
        let _ = next_state.dns.save_fake_ip();
        let next_dns = Arc::clone(&next_state.dns);
        self.shared.state.store(Arc::new(next_state));
        self.shared.dns_slot.store(next_dns);
        self.shared.generation.fetch_add(1, Ordering::AcqRel);
        self.shared
            .log_bus
            .publish("INFO", "nebula-runtime", "configuration reloaded");
        Ok(report.warnings)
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
        let next_state = RuntimeState::build_with_fake_ip(cfg, reuse_pool)?;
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
        if state.config.kernel.max_connections > 0
            && self.shared.tracker.stats_ref().active_connections()
                >= state.config.kernel.max_connections as u64
        {
            return Err(NebulaError::Protocol("max_connections reached".into()));
        }

        // If sniffing is required, fall back seamlessly to the general PeekStream path.
        if state
            .sniffer
            .should_sniff_for(&meta, state.router.needs_sniff())
        {
            return self.handle_tcp(Box::new(stream), meta).await;
        }

        if let Some(ip) = meta.dst.as_ip()
            && let Some(dom) = state.dns.lookup_fake_ip(ip)
        {
            meta.fake_ip = Some(ip);
            meta.fake_ip_domain = Some(dom);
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
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = if state.groups.is_empty() {
            vec![outbound.tag().to_string()]
        } else {
            resolve_outbound_chain(outbound.tag(), &state.groups)
        };

        let dial_target = meta.effective_target();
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

        if let Some(res) = outbound
            .dial_tcp_native(&dial_target, &tracked.metadata)
            .await
        {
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

        let upstream = outbound.dial_tcp(&dial_target, &tracked.metadata).await?;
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

    async fn handle_tcp(&self, stream: ProxyStream, mut meta: SessionMetadata) -> Result<()> {
        let state = self.shared.state.load_full();
        if state.config.kernel.max_connections > 0
            && self.shared.tracker.stats_ref().active_connections()
                >= state.config.kernel.max_connections as u64
        {
            return Err(NebulaError::Protocol("max_connections reached".into()));
        }

        // 1. Fake-IP reverse lookup
        if let Some(ip) = meta.dst.as_ip()
            && let Some(dom) = state.dns.lookup_fake_ip(ip)
        {
            meta.fake_ip = Some(ip);
            meta.fake_ip_domain = Some(dom);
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
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = if state.groups.is_empty() {
            vec![outbound.tag().to_string()]
        } else {
            resolve_outbound_chain(outbound.tag(), &state.groups)
        };

        let dial_target = meta.effective_target();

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

        let upstream = outbound.dial_tcp(&dial_target, &tracked.metadata).await?;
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

    async fn handle_udp(
        &self,
        client: Box<dyn PacketConn>,
        mut meta: SessionMetadata,
    ) -> Result<()> {
        let state = self.shared.state.load_full();
        if state.config.kernel.max_connections > 0
            && self.shared.tracker.stats_ref().active_connections()
                >= state.config.kernel.max_connections as u64
        {
            return Err(NebulaError::Protocol("max_connections reached".into()));
        }
        if state
            .router
            .needs_process(state.config.kernel.find_process_mode)
        {
            meta.process = lookup_process(
                Network::Udp,
                meta.src_addr,
                state.config.kernel.find_process_mode,
            );
        }
        let first_pkt = client.recv_packet().await?;

        meta.dst = first_pkt.dst.clone();
        if let Some(ip) = meta.dst.as_ip()
            && let Some(dom) = state.dns.lookup_fake_ip(ip)
        {
            meta.fake_ip = Some(ip);
            meta.fake_ip_domain = Some(dom);
        }
        if let Some(sniff) = state.sniffer.sniff_udp(&first_pkt.payload, &meta) {
            if state.config.sniffer.override_destination
                && let Some(host) = &sniff.host
            {
                meta.dst = TargetAddr::from_domain(host, meta.dst.port);
            }
            meta.sniff = Some(sniff);
        }

        let dns_ref: &dyn DnsResolver = state.dns.as_ref();
        let decision = state.router.match_session(&meta, Some(dns_ref)).await?;
        meta.matched_rule = Some(decision.matched_rule_desc);
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = if state.groups.is_empty() {
            vec![outbound.tag().to_string()]
        } else {
            resolve_outbound_chain(outbound.tag(), &state.groups)
        };

        let tracked = self.shared.tracker.track(meta);
        let mut fwd_pkt = first_pkt;
        fwd_pkt.dst = tracked.metadata.effective_target();
        let remote = outbound.dial_udp(&fwd_pkt.dst, &tracked.metadata).await?;
        let first_len = fwd_pkt.payload.len() as u64;
        remote.send_packet(fwd_pkt).await?;
        tracked
            .upload_bytes
            .fetch_add(first_len, std::sync::atomic::Ordering::Relaxed);

        let idle = Duration::from_secs(state.config.kernel.idle_timeout_secs.max(10));
        let stats = self.shared.tracker.stats_ref();
        stats.add_upload(first_len);
        let cancel_fut = tracked.wait_cancelled();
        tokio::pin!(cancel_fut);
        let mut idle_sleep = std::pin::pin!(tokio::time::sleep(idle));

        loop {
            tokio::select! {
                _ = &mut cancel_fut => break,
                _ = &mut idle_sleep => break,
                res = client.recv_packet() => {
                    match res {
                        Ok(mut pkt) => {
                            if let Some(ip) = pkt.dst.as_ip()
                                && let Some(dom) = state.dns.lookup_fake_ip(ip)
                            {
                                pkt.dst = TargetAddr::from_domain(dom, pkt.dst.port);
                            }
                            let n = pkt.payload.len() as u64;
                            if remote.send_packet(pkt).await.is_err() {
                                break;
                            }
                            tracked.upload_bytes.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                            stats.add_upload(n);
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
                res = remote.recv_packet() => {
                    match res {
                        Ok(pkt) => {
                            let n = pkt.payload.len() as u64;
                            if client.send_packet(pkt).await.is_err() {
                                break;
                            }
                            tracked.download_bytes.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                            stats.add_download(n);
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
            }
        }

        let _ = remote.close().await;
        Ok(())
    }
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

    fn validate_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>> {
        let (_cfg, report) = load_from_str(raw, format, |k| std::env::var(k).ok())?;
        Ok(report.warnings)
    }

    async fn reload_config(&self, raw: &str, format: ConfigFormat) -> Result<Vec<String>> {
        let (cfg, _report) = load_from_str(raw, format, |k| std::env::var(k).ok())?;
        self.reload(cfg)
    }

    fn list_outbounds(&self) -> Vec<OutboundInfo> {
        let state = self.state();
        let mut list: Vec<OutboundInfo> = state
            .outbounds
            .values()
            .map(|o| OutboundInfo {
                tag: o.tag().to_string(),
                kind: o.kind().to_string(),
                supports_udp: o.supports_udp(),
            })
            .collect();
        list.sort_by(|a, b| a.tag.cmp(&b.tag));
        list
    }

    fn list_groups(&self) -> Vec<GroupInfo> {
        self.state()
            .groups
            .iter()
            .map(|g| GroupInfo {
                tag: g.tag().to_string(),
                group_type: g.group_type().to_string(),
                members: g.members(),
                selected: g.selected(),
                delays: g.last_delays(),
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
        group.select(member)?;
        if let Some(sel_path) = &state.config.kernel.store_selected {
            let map = collect_selections(&state.groups);
            let _ = save_selections(sel_path, &map);
        }
        self.shared.log_bus.publish(
            "INFO",
            "group",
            format!("group '{name}' selected '{member}'"),
        );
        Ok(())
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
        Ok(group
            .test_all(url, Duration::from_millis(timeout_ms.max(100)))
            .await)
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
        self.state()
            .config
            .rules
            .iter()
            .enumerate()
            .map(|(index, r)| RuleSummary {
                index,
                matcher: r.matcher.to_string(),
                action: r.action.to_string(),
                no_resolve: r.no_resolve,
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
        let ob = state
            .outbounds
            .get(tag)
            .cloned()
            .ok_or_else(|| NebulaError::Validation(format!("outbound '{tag}' not found")))?;
        let target_url = url.unwrap_or("https://www.gstatic.com/generate_204");
        Ok(
            probe_outbound_http_delay(&ob, target_url, Duration::from_millis(timeout_ms.max(100)))
                .await,
        )
    }

    fn list_providers(&self) -> Vec<ProviderInfo> {
        let cfg = &self.state().config;
        let stats = self.shared.provider_stats.read();
        let mut out = Vec::new();
        for p in &cfg.providers.proxies {
            let (count, ts) = stats.get(&p.tag).copied().unwrap_or((0, 0));
            out.push(ProviderInfo {
                tag: p.tag.clone(),
                kind: "proxy".into(),
                source: p.source.clone(),
                count,
                last_updated_unix: (ts > 0).then_some(ts),
            });
        }
        for p in &cfg.providers.rules {
            let (count, ts) = stats.get(&p.tag).copied().unwrap_or((0, 0));
            out.push(ProviderInfo {
                tag: p.tag.clone(),
                kind: "rule".into(),
                source: p.source.clone(),
                count,
                last_updated_unix: (ts > 0).then_some(ts),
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
        let mut proxy_loaded = 0usize;
        for prov in &cur_cfg.providers.proxies {
            match load_proxy_provider(prov).await {
                Ok(list) => {
                    let tags: Vec<String> = list.iter().map(|o| o.tag.clone()).collect();
                    let cnt = tags.len();
                    proxy_loaded += cnt;
                    self.shared
                        .provider_stats
                        .write()
                        .insert(prov.tag.clone(), (cnt, now_unix));
                    provider_members.insert(prov.tag.clone(), tags);
                    extra_outbounds.extend(list);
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
            for ptag in &g.providers {
                if let Some(names) = provider_members.get(ptag) {
                    for name in names {
                        let keep = filter.as_ref().is_none_or(|re| re.is_match(name));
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
                    rule_sets.insert(prov.tag.clone(), Arc::new(compiled));
                    self.shared
                        .provider_stats
                        .write()
                        .insert(prov.tag.clone(), (1, now_unix));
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
        if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(kb_str) = rest.split_whitespace().next()
                    && let Ok(kb) = kb_str.parse::<u64>()
                {
                    return kb * 1024;
                }
            }
        }
    }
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
        let (cfg, _) = load_from_str(raw, ConfigFormat::Toml, |_| None).unwrap();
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
}
