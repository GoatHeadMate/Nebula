//! Outbound registry resolving `dialer_proxy` chains in topological order.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nebula_config::{OutboundConfig, OutboundKind};
use nebula_core::{
    DnsResolver, NebulaError, Outbound, PacketConn, ProxyStream, Result, SessionMetadata,
    TargetAddr,
};
use nebula_transport::{Dialer, DirectDialer, OutboundDialer};

use crate::direct::DirectOutbound;
use crate::dns_out::DnsOutbound;
use crate::http::HttpOutbound;
use crate::reject::RejectOutbound;
use crate::shadowsocks::ShadowsocksOutbound;
use crate::socks5::Socks5Outbound;
use crate::trojan::TrojanOutbound;
use crate::vless::VlessOutbound;
use crate::vmess::VmessOutbound;

/// Registry mapping outbound tags to runtime [`Outbound`] instances.
#[derive(Default)]
pub struct OutboundRegistry {
    outbounds: HashMap<String, Arc<dyn Outbound>>,
}

impl OutboundRegistry {
    /// Builds all configured outbounds in topological order respecting `dialer_proxy`.
    pub fn build(
        configs: &[OutboundConfig],
        resolver: Arc<dyn DnsResolver>,
        tcp_concurrent: bool,
    ) -> Result<Self> {
        let mut by_tag: HashMap<&str, &OutboundConfig> = HashMap::new();
        for cfg in configs {
            by_tag.insert(cfg.tag.as_str(), cfg);
        }

        let mut built: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        let mut visiting: HashSet<String> = HashSet::new();

        for cfg in configs {
            build_one(
                cfg.tag.as_str(),
                &by_tag,
                &resolver,
                tcp_concurrent,
                &mut visiting,
                &mut built,
            )?;
        }

        // Always provide built-in implicit direct/reject/dns if not explicitly overridden.
        built.entry("direct".into()).or_insert_with(|| {
            Arc::new(DirectOutbound::new(
                "direct",
                Some(Arc::clone(&resolver)),
                None,
                None,
                tcp_concurrent,
                true,
            ))
        });
        built
            .entry("reject".into())
            .or_insert_with(|| Arc::new(RejectOutbound::new("reject")));
        built
            .entry("dns".into())
            .or_insert_with(|| Arc::new(DnsOutbound::new("dns", Arc::clone(&resolver))));

        Ok(Self { outbounds: built })
    }

    /// Looks up an outbound by tag.
    pub fn get(&self, tag: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(tag).cloned()
    }

    /// Inserts or replaces an outbound.
    pub fn insert(&mut self, outbound: Arc<dyn Outbound>) {
        self.outbounds.insert(outbound.tag().to_string(), outbound);
    }

    /// Returns all registered outbound tags sorted alphabetically.
    pub fn list_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.outbounds.keys().cloned().collect();
        tags.sort();
        tags
    }

    /// Consumes the registry into its inner map.
    pub fn into_map(self) -> HashMap<String, Arc<dyn Outbound>> {
        self.outbounds
    }

    /// Returns a cloned map reference suitable for group builders.
    pub fn as_map_mut(&mut self) -> &mut HashMap<String, Arc<dyn Outbound>> {
        &mut self.outbounds
    }
}

fn build_one(
    tag: &str,
    configs: &HashMap<&str, &OutboundConfig>,
    resolver: &Arc<dyn DnsResolver>,
    tcp_concurrent: bool,
    visiting: &mut HashSet<String>,
    built: &mut HashMap<String, Arc<dyn Outbound>>,
) -> Result<Arc<dyn Outbound>> {
    if let Some(existing) = built.get(tag) {
        return Ok(Arc::clone(existing));
    }
    let cfg = configs
        .get(tag)
        .ok_or_else(|| NebulaError::Config(format!("unknown outbound '{tag}'")))?;
    if !visiting.insert(tag.to_string()) {
        return Err(NebulaError::Validation(format!(
            "dialer_proxy cycle detected at '{tag}'"
        )));
    }

    let dialer: Arc<dyn Dialer> = if let Some(dp_tag) = &cfg.common.dialer_proxy {
        let dp = build_one(dp_tag, configs, resolver, tcp_concurrent, visiting, built)?;
        Arc::new(OutboundDialer::new(dp))
    } else {
        Arc::new(DirectDialer::new(
            Some(Arc::clone(resolver)),
            cfg.common.interface.clone(),
            cfg.common.routing_mark,
            tcp_concurrent,
            Duration::from_secs(10),
        ))
    };

    let outbound: Arc<dyn Outbound> = match &cfg.kind {
        OutboundKind::Direct => Arc::new(DirectOutbound::new(
            cfg.tag.clone(),
            Some(Arc::clone(resolver)),
            cfg.common.interface.clone(),
            cfg.common.routing_mark,
            tcp_concurrent,
            cfg.common.udp,
        )),
        OutboundKind::Reject => Arc::new(RejectOutbound::new(cfg.tag.clone())),
        OutboundKind::Dns => Arc::new(DnsOutbound::new(cfg.tag.clone(), Arc::clone(resolver))),
        OutboundKind::Socks5 {
            server,
            port,
            username,
            password,
            tls,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(Socks5Outbound::new(
                cfg.tag.clone(),
                target,
                username.clone(),
                password.clone(),
                tls.clone(),
                cfg.common.udp,
                dialer,
            ))
        }
        OutboundKind::Http {
            server,
            port,
            username,
            password,
            tls,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(HttpOutbound::new(
                cfg.tag.clone(),
                target,
                username.clone(),
                password.clone(),
                tls.clone(),
                dialer,
            ))
        }
        OutboundKind::Shadowsocks {
            server,
            port,
            method,
            password,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(ShadowsocksOutbound::new(
                cfg.tag.clone(),
                target,
                method,
                password,
                cfg.common.udp,
                dialer,
            )?)
        }
        OutboundKind::Trojan {
            server,
            port,
            password,
            tls,
            transport,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(TrojanOutbound::new(
                cfg.tag.clone(),
                target,
                password,
                tls.clone(),
                transport.clone(),
                cfg.common.udp,
                dialer,
            ))
        }
        OutboundKind::Vmess {
            server,
            port,
            uuid,
            cipher,
            tls,
            transport,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(VmessOutbound::new(
                cfg.tag.clone(),
                target,
                uuid,
                cipher,
                tls.clone(),
                transport.clone(),
                cfg.common.udp,
                dialer,
            )?)
        }
        OutboundKind::Vless {
            server,
            port,
            uuid,
            flow,
            tls,
            transport,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(VlessOutbound::new(
                cfg.tag.clone(),
                target,
                uuid,
                flow.clone(),
                tls.clone(),
                transport.clone(),
                cfg.common.udp,
                dialer,
            )?)
        }
        OutboundKind::Hysteria2 { .. } => Arc::new(PlaceholderOutbound::new(
            cfg.tag.clone(),
            "hysteria2",
            "Phase 3",
        )),
        OutboundKind::Tuic { .. } => {
            Arc::new(PlaceholderOutbound::new(cfg.tag.clone(), "tuic", "Phase 3"))
        }
        OutboundKind::WireGuard { .. } => Arc::new(PlaceholderOutbound::new(
            cfg.tag.clone(),
            "wireguard",
            "Phase 3",
        )),
        OutboundKind::Ssh { .. } => {
            Arc::new(PlaceholderOutbound::new(cfg.tag.clone(), "ssh", "Phase 3"))
        }
    };

    visiting.remove(tag);
    built.insert(tag.to_string(), Arc::clone(&outbound));
    Ok(outbound)
}

/// Forward-compatible placeholder for protocol outbounds scheduled in Phase 2/3.
pub struct PlaceholderOutbound {
    tag: String,
    kind: &'static str,
    phase: &'static str,
}

impl PlaceholderOutbound {
    /// Creates a new placeholder outbound.
    pub fn new(tag: String, kind: &'static str, phase: &'static str) -> Self {
        Self { tag, kind, phase }
    }
}

#[async_trait]
impl Outbound for PlaceholderOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn supports_udp(&self) -> bool {
        false
    }

    async fn dial_tcp(&self, _dst: &TargetAddr, _meta: &SessionMetadata) -> Result<ProxyStream> {
        Err(NebulaError::Unsupported(format!(
            "outbound protocol '{}' ({}) is scheduled for {}",
            self.kind, self.tag, self.phase
        )))
    }

    async fn dial_udp(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>> {
        Err(NebulaError::Unsupported(format!(
            "outbound protocol '{}' ({}) is scheduled for {}",
            self.kind, self.tag, self.phase
        )))
    }
}
