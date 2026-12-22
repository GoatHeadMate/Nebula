//! Core runtime orchestrator wiring together DNS, sniffer, router, outbounds, groups,
//! inbounds, hot-reload, and the Axum control API.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use nebula_api::{
    ControlPlane, GroupInfo, KernelInfo, LogEntry, OutboundInfo, RuleSummary, build_router,
};
use nebula_config::{
    ConfigFormat, FindProcessMode, InboundKind, NebulaConfig, RuleAction, RuleSetFormat,
    load_from_str,
};
use nebula_core::{
    ConnId, ConnTracker, ConnectionSnapshot, DnsResolver, NebulaError, Network, Outbound,
    PacketConn, ProxyStream, ResolveStrategy, Result, SessionMetadata, TargetAddr,
    copy_bidirectional_counted,
};
use nebula_dns::{DnsServer, NebulaDnsResolver};
use nebula_group::{ProxyGroup, build_groups};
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
use nebula_tun::TunInbound;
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
    /// Outbound + group lookup table.
    pub outbounds: HashMap<String, Arc<dyn Outbound>>,
    /// Ordered proxy groups for API inspection and mutation.
    pub groups: Vec<Arc<dyn ProxyGroup>>,
}

impl RuntimeState {
    /// Compiles a complete runtime snapshot from a validated [`NebulaConfig`].
    pub fn build(config: NebulaConfig) -> Result<Self> {
        let dns = NebulaDnsResolver::from_config(&config.dns, None)?;
        let dns_trait: Arc<dyn DnsResolver> = dns.clone();

        let mut out_registry = OutboundRegistry::build(
            &config.outbounds,
            Arc::clone(&dns_trait),
            config.kernel.tcp_concurrent,
        )?;
        let groups = build_groups(&config.groups, out_registry.as_map_mut())?;
        let outbounds = out_registry.into_map();

        let rule_sets = load_local_rule_sets(&config)?;
        let (geoip, geosite) = load_geodata(&config);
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
        None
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

/// Main Nebula proxy kernel runtime.
pub struct NebulaKernel {
    state: Arc<ArcSwap<RuntimeState>>,
    tracker: Arc<ConnTracker>,
    log_bus: Arc<LogBus>,
    started_at: Instant,
    cancel: CancellationToken,
    bound: BoundAddresses,
}

impl NebulaKernel {
    /// Validates configuration, builds runtime state, and starts all configured listeners.
    pub async fn start(config: NebulaConfig) -> Result<Arc<Self>> {
        config.validate()?;
        let initial_state = Arc::new(RuntimeState::build(config.clone())?);
        let shared_state = Arc::new(ArcSwap::from(Arc::clone(&initial_state)));
        let tracker = Arc::new(ConnTracker::new(512));
        let log_bus = Arc::new(LogBus::new(config.logging.ring_buffer_size));
        let cancel = CancellationToken::new();

        let kernel = Arc::new(Self {
            state: Arc::clone(&shared_state),
            tracker: Arc::clone(&tracker),
            log_bus: Arc::clone(&log_bus),
            started_at: Instant::now(),
            cancel: cancel.clone(),
            bound: BoundAddresses::default(),
        });

        let handler: Arc<dyn SessionHandler> = Arc::new(KernelSessionHandler {
            kernel: Arc::clone(&kernel),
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
                        DnsInbound::new(tag, Arc::clone(&initial_state.dns), *listen, *enable_tcp);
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
                    ..
                } => {
                    let inbound = TunInbound::new(
                        tag,
                        interface_name.clone(),
                        *ipv4_cidr,
                        *ipv6_cidr,
                        *mtu,
                        *auto_route,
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
                DnsServer::new(Arc::clone(&initial_state.dns), addr, config.dns.enable_tcp);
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
            let app = build_router(
                kernel.clone(),
                config.api.secret.clone(),
                config.api.enable_ws,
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

        // Return a fresh Arc carrying actual bound addresses while sharing the exact same ArcSwap/tracker/log_bus.
        let final_kernel = Arc::new(Self {
            state: Arc::clone(&shared_state),
            tracker: Arc::clone(&kernel.tracker),
            log_bus: Arc::clone(&kernel.log_bus),
            started_at: kernel.started_at,
            cancel: kernel.cancel.clone(),
            bound,
        });
        Ok(final_kernel)
    }

    /// Returns the actual socket addresses bound by inbounds, DNS, and API.
    pub fn bound_addresses(&self) -> &BoundAddresses {
        &self.bound
    }

    /// Returns a lock-free snapshot of the current [`RuntimeState`].
    pub fn state(&self) -> Arc<RuntimeState> {
        self.state.load_full()
    }

    /// Atomically validates, builds, and swaps in a new [`NebulaConfig`].
    ///
    /// On any error, the previous active state stays completely untouched.
    pub fn reload(&self, new_config: NebulaConfig) -> Result<Vec<String>> {
        let report = new_config.validate()?;
        let next_state = RuntimeState::build(new_config)?;
        self.state.store(Arc::new(next_state));
        self.log_bus
            .publish("INFO", "nebula-runtime", "configuration reloaded");
        Ok(report.warnings)
    }

    /// Gracefully stops all listeners and cancels active connections.
    pub fn shutdown(&self) {
        self.cancel.cancel();
        let closed = self.tracker.close_all();
        self.log_bus.publish(
            "INFO",
            "nebula-runtime",
            format!("kernel shutdown signaled ({closed} connections closed)"),
        );
    }
}

struct KernelSessionHandler {
    kernel: Arc<NebulaKernel>,
}

#[async_trait]
impl SessionHandler for KernelSessionHandler {
    async fn handle_tcp(&self, stream: ProxyStream, mut meta: SessionMetadata) -> Result<()> {
        let state = self.kernel.state();

        // 1. Fake-IP reverse lookup
        if let Some(ip) = meta.dst.as_ip()
            && let Some(dom) = state.dns.lookup_fake_ip(ip)
        {
            meta.fake_ip = Some(ip);
            meta.fake_ip_domain = Some(dom);
        }

        // 2. Linux /proc process attribution
        if !matches!(state.config.kernel.find_process_mode, FindProcessMode::Off) {
            meta.process = lookup_process(
                Network::Tcp,
                meta.src_addr,
                state.config.kernel.find_process_mode,
            );
        }

        // 3. Zero-loss protocol sniffing
        let (peeked, sniff_res) = state.sniffer.sniff_tcp(stream, &meta).await?;
        if let Some(sniff) = sniff_res {
            if state.config.sniffer.override_destination
                && let Some(host) = &sniff.host
            {
                meta.dst = TargetAddr::from_domain(host, meta.dst.port);
            }
            meta.sniff = Some(sniff);
        }

        // 4. Route decision with lazy DNS
        let dns_ref: &dyn DnsResolver = state.dns.as_ref();
        let decision = state.router.match_session(&meta, Some(dns_ref)).await?;
        if let Some(ip) = decision.resolved_ips.first() {
            meta.resolved_ip = Some(*ip);
        }
        meta.matched_rule = Some(decision.matched_rule_desc.clone());
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = vec![outbound.tag().to_string()];

        let dial_target = if let Some(dom) = meta.effective_domain() {
            TargetAddr::from_domain(dom, meta.dst.port)
        } else {
            meta.effective_target()
        };

        debug!(
            conn_id = %meta.id,
            dst = %dial_target,
            rule = %decision.matched_rule_desc,
            outbound = %outbound.tag(),
            "routing TCP session"
        );

        let tracked = self.kernel.tracker.register(meta.clone());
        self.kernel.log_bus.publish(
            "INFO",
            "router",
            format!(
                "TCP {} -> {} via {}",
                dial_target,
                decision.action,
                outbound.tag()
            ),
        );

        let result = async {
            let upstream = outbound.dial_tcp(&dial_target, &meta).await?;
            let idle = Duration::from_secs(state.config.kernel.idle_timeout_secs.max(10));
            copy_bidirectional_counted(
                peeked,
                upstream,
                idle,
                Arc::clone(&tracked.upload_bytes),
                Arc::clone(&tracked.download_bytes),
                Some(self.kernel.tracker.stats()),
                tracked.cancel.clone(),
            )
            .await
        }
        .await;

        self.kernel.tracker.unregister(tracked.id);
        match result {
            Ok(_) => Ok(()),
            Err(NebulaError::Rejected(msg)) => Err(NebulaError::Rejected(msg)),
            Err(e) => Err(e),
        }
    }

    async fn handle_udp(
        &self,
        client: Box<dyn PacketConn>,
        mut meta: SessionMetadata,
    ) -> Result<()> {
        let state = self.kernel.state();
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
        meta.matched_rule = Some(decision.matched_rule_desc.clone());
        let outbound = state.resolve_action_outbound(&decision.action)?;
        meta.outbound_chain = vec![outbound.tag().to_string()];

        let tracked = self.kernel.tracker.register(meta.clone());
        let remote = outbound.dial_udp(&meta.effective_target(), &meta).await?;

        let mut fwd_pkt = first_pkt;
        fwd_pkt.dst = meta.effective_target();
        remote.send_packet(fwd_pkt).await?;

        let idle = Duration::from_secs(state.config.kernel.idle_timeout_secs.max(10));
        let stats = self.kernel.tracker.stats();
        let cancel = tracked.cancel.clone();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = tokio::time::timeout(idle, client.recv_packet()) => {
                    match res {
                        Ok(Ok(mut pkt)) => {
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
                        }
                        _ => break,
                    }
                }
                res = tokio::time::timeout(idle, remote.recv_packet()) => {
                    match res {
                        Ok(Ok(pkt)) => {
                            let n = pkt.payload.len() as u64;
                            if client.send_packet(pkt).await.is_err() {
                                break;
                            }
                            tracked.download_bytes.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                            stats.add_download(n);
                        }
                        _ => break,
                    }
                }
            }
        }

        self.kernel.tracker.unregister(tracked.id);
        let _ = remote.close().await;
        Ok(())
    }
}

#[async_trait]
impl ControlPlane for NebulaKernel {
    fn info(&self) -> KernelInfo {
        let state = self.state();
        let snap = self.tracker.stats().snapshot();
        KernelInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode: state.config.kernel.mode,
            uptime_secs: self.started_at.elapsed().as_secs(),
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
        self.log_bus.publish(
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
        self.tracker.snapshot_all()
    }

    fn close_connection(&self, id: ConnId) -> bool {
        self.tracker.close(id)
    }

    fn close_all_connections(&self) -> usize {
        self.tracker.close_all()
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
        self.log_bus.publish("INFO", "dns", "cache flushed");
    }

    async fn refresh_providers(&self) -> Result<serde_json::Value> {
        let cur_cfg = self.state().config.clone();
        let dns_trait: Arc<dyn DnsResolver> = self.state().dns.clone();

        let mut extra_outbounds = cur_cfg.outbounds.clone();
        let mut provider_members: HashMap<String, Vec<String>> = HashMap::new();
        let mut proxy_loaded = 0usize;
        for prov in &cur_cfg.providers.proxies {
            match load_proxy_provider(prov).await {
                Ok(list) => {
                    let tags: Vec<String> = list.iter().map(|o| o.tag.clone()).collect();
                    proxy_loaded += tags.len();
                    provider_members.insert(prov.tag.clone(), tags);
                    extra_outbounds.extend(list);
                }
                Err(e) => {
                    self.log_bus.publish(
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
                    rules_loaded += 1;
                }
                Err(e) => {
                    self.log_bus.publish(
                        "WARN",
                        "provider",
                        format!("rule provider '{}' failed: {e}", prov.tag),
                    );
                }
            }
        }

        let mut out_registry = OutboundRegistry::build(
            &extra_outbounds,
            Arc::clone(&dns_trait),
            cur_cfg.kernel.tcp_concurrent,
        )?;
        let groups = build_groups(&groups_cfg, out_registry.as_map_mut())?;
        let outbounds = out_registry.into_map();
        let (geoip, geosite) = load_geodata(&cur_cfg);
        let router = CompiledRouter::compile(&cur_cfg, rule_sets, geoip, geosite)?;

        let next = RuntimeState {
            config: cur_cfg,
            dns: Arc::clone(&self.state().dns),
            sniffer: Sniffer::new(self.state().config.sniffer.clone()),
            router,
            outbounds,
            groups,
        };
        self.state.store(Arc::new(next));
        self.log_bus.publish(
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

    fn tracker(&self) -> Arc<ConnTracker> {
        Arc::clone(&self.tracker)
    }

    fn subscribe_logs(&self) -> broadcast::Receiver<LogEntry> {
        self.log_bus.subscribe()
    }
}
