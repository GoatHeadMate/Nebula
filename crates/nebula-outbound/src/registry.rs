//! Outbound registry resolving `dialer_proxy` chains in topological order.
//!
//! All 13 Nebula outbound protocol kinds are fully implemented with zero placeholders.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use nebula_config::{OutboundConfig, OutboundKind};
use nebula_core::{DnsResolver, NebulaError, Outbound, Result, TargetAddr};
use nebula_transport::{Dialer, DirectDialer, OutboundDialer};

use crate::direct::DirectOutbound;
use crate::dns_out::DnsOutbound;
use crate::http::HttpOutbound;
use crate::hysteria2::Hysteria2Outbound;
use crate::reject::RejectOutbound;
use crate::shadowsocks::ShadowsocksOutbound;
use crate::socks5::Socks5Outbound;
use crate::ssh::SshOutbound;
use crate::trojan::TrojanOutbound;
use crate::tuic::TuicOutbound;
use crate::vless::VlessOutbound;
use crate::vmess::VmessOutbound;
use crate::wireguard::WireGuardOutbound;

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

    /// Returns a mutable reference to the inner map suitable for group builders.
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
        OutboundKind::Hysteria2 {
            server,
            port,
            password,
            up_mbps,
            down_mbps,
            obfs_password,
            tls,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(Hysteria2Outbound::new(
                cfg.tag.clone(),
                target,
                password.clone(),
                *up_mbps,
                *down_mbps,
                obfs_password.clone(),
                tls.clone(),
                cfg.common.udp,
            ))
        }
        OutboundKind::Tuic {
            server,
            port,
            uuid,
            password,
            udp_relay_mode,
            congestion_control,
            reduce_rtt,
            tls,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(TuicOutbound::new(
                cfg.tag.clone(),
                target,
                uuid,
                password.clone(),
                udp_relay_mode,
                congestion_control.clone(),
                *reduce_rtt,
                tls.clone(),
                cfg.common.udp,
            )?)
        }
        OutboundKind::WireGuard {
            server,
            port,
            private_key,
            public_key,
            preshared_key,
            addresses,
            mtu,
            reserved,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(WireGuardOutbound::new(
                cfg.tag.clone(),
                target,
                private_key,
                public_key,
                preshared_key.as_deref(),
                addresses.clone(),
                *mtu,
                *reserved,
                cfg.common.udp,
            )?)
        }
        OutboundKind::Ssh {
            server,
            port,
            user,
            password,
            private_key_path,
        } => {
            let target = format!("{server}:{port}").parse::<TargetAddr>()?;
            Arc::new(SshOutbound::new(
                cfg.tag.clone(),
                target,
                user.clone(),
                password.clone(),
                private_key_path.clone(),
                dialer,
            ))
        }
    };

    visiting.remove(tag);
    built.insert(tag.to_string(), Arc::clone(&outbound));
    Ok(outbound)
}
