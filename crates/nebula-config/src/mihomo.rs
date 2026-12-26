//! Mihomo / Clash Verge YAML configuration loader translating standard Clash configs
//! into Nebula's strongly-typed [`NebulaConfig`].

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nebula_core::{NebulaError, ResolveStrategy, Result, SniffProtocol};
use serde_yaml_ng::Value;

use crate::rule::{RuleAction, RuleConfig, parse_clash_rule};
use crate::schema::{
    DnsFallbackFilter, DnsPolicyRule, DnsUpstreamConfig, DnsUpstreamKind, FindProcessMode,
    GroupConfig, GroupKind, InboundConfig, InboundKind, KernelMode, LoadBalanceStrategy,
    MuxConfig, NebulaConfig, OutboundCommon, OutboundConfig, OutboundKind, ProxyProviderConfig,
    RealityConfig, RuleProviderConfig, RuleSetBehavior, RuleSetFormat, TlsConfig, TransportConfig,
    UserCredential,
};

/// Returns `true` if a deserialized YAML/JSON document looks like a Mihomo/Clash config
/// rather than a native Nebula config.
pub fn is_mihomo_yaml(doc: &Value) -> bool {
    let Some(map) = doc.as_mapping() else {
        return false;
    };
    let has_key = |k: &str| map.contains_key(Value::String(k.to_string()));
    // Native Nebula root keys.
    let native_markers = ["kernel", "inbounds", "outbounds", "groups", "providers"];
    if native_markers.iter().any(|k| has_key(k)) {
        return false;
    }
    let mihomo_markers = [
        "mixed-port",
        "socks-port",
        "port",
        "redir-port",
        "tproxy-port",
        "external-controller",
        "external-controller-unix",
        "external-controller-pipe",
        "proxies",
        "proxy-groups",
        "proxy-providers",
        "rule-providers",
        "allow-lan",
        "bind-address",
        "mode",
        "log-level",
        "tun",
        "listeners",
        "sub-rules",
        "hosts",
        "rules",
        "dns",
    ];
    mihomo_markers.iter().any(|k| has_key(k))
}

fn get_str<'a>(map: &'a serde_yaml_ng::Mapping, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn get_bool(map: &serde_yaml_ng::Mapping, key: &str) -> Option<bool> {
    map.get(key).and_then(Value::as_bool)
}

fn get_u64(map: &serde_yaml_ng::Mapping, key: &str) -> Option<u64> {
    map.get(key).and_then(Value::as_u64)
}

fn get_map<'a>(
    map: &'a serde_yaml_ng::Mapping,
    key: &str,
) -> Option<&'a serde_yaml_ng::Mapping> {
    map.get(key).and_then(Value::as_mapping)
}

fn get_seq<'a>(map: &'a serde_yaml_ng::Mapping, key: &str) -> Option<&'a [Value]> {
    map.get(key).and_then(Value::as_sequence).map(Vec::as_slice)
}

fn get_str_vec(map: &serde_yaml_ng::Mapping, key: &str) -> Vec<String> {
    get_seq(map, key)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_path(raw: &str, home_dir: Option<&Path>) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else if let Some(dir) = home_dir {
        dir.join(p)
    } else {
        p
    }
}

fn parse_bind_ip(bind_address: &str, allow_lan: bool) -> IpAddr {
    if !allow_lan {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    }
    let trimmed = bind_address.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    }
    trimmed
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn parse_auth_list(raw: &[String]) -> Vec<UserCredential> {
    raw.iter()
        .filter_map(|entry| {
            let (u, p) = entry.split_once(':')?;
            Some(UserCredential {
                username: u.to_string(),
                password: p.to_string(),
            })
        })
        .collect()
}

fn parse_bandwidth_mbps(v: Option<&Value>) -> Option<u32> {
    let val = v?;
    if let Some(n) = val.as_u64() {
        return Some(n as u32);
    }
    let s = val.as_str()?.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult) = if let Some(r) = s.strip_suffix("gbps") {
        (r.trim(), 1000.0)
    } else if let Some(r) = s.strip_suffix("mbps") {
        (r.trim(), 1.0)
    } else if let Some(r) = s.strip_suffix("kbps") {
        (r.trim(), 0.001)
    } else if let Some(r) = s.strip_suffix("bps") {
        (r.trim(), 0.000_001)
    } else {
        (s.as_str(), 1.0)
    };
    let n: f64 = num_str.parse().ok()?;
    Some((n * mult).max(1.0) as u32)
}

fn normalize_ipv4_net(raw: &str) -> Option<Ipv4Net> {
    let net: Ipv4Net = raw.trim().parse().ok()?;
    Ipv4Net::new(net.network(), net.prefix_len()).ok()
}

fn normalize_ipv6_net(raw: &str) -> Option<Ipv6Net> {
    let net: Ipv6Net = raw.trim().parse().ok()?;
    Ipv6Net::new(net.network(), net.prefix_len()).ok()
}

fn normalize_ip_net(raw: &str) -> Option<IpNet> {
    let net: IpNet = raw.trim().parse().ok()?;
    Some(match net {
        IpNet::V4(v4) => IpNet::V4(Ipv4Net::new(v4.network(), v4.prefix_len()).ok()?),
        IpNet::V6(v6) => IpNet::V6(Ipv6Net::new(v6.network(), v6.prefix_len()).ok()?),
    })
}

fn normalize_builtin_member(name: &str) -> String {
    match name.trim().to_ascii_uppercase().as_str() {
        "DIRECT" | "COMPATIBLE" | "PASS" => "direct".into(),
        "REJECT" => "reject".into(),
        "REJECT-DROP" | "REJECT_DROP" => "reject_drop".into(),
        "DNS" => "dns".into(),
        _ => name.trim().to_string(),
    }
}

/// Parses a Clash/Mihomo YAML document into `(NebulaConfig, warnings)`.
pub fn parse_mihomo_yaml(doc: &Value, home_dir: Option<&Path>) -> Result<(NebulaConfig, Vec<String>)> {
    let root = doc
        .as_mapping()
        .ok_or_else(|| NebulaError::Config("Mihomo YAML root must be a mapping".into()))?;
    let mut cfg = NebulaConfig::default();
    let mut warnings = Vec::new();

    cfg.kernel.home_dir = home_dir.map(Path::to_path_buf);
    if let Some(dir) = home_dir {
        cfg.kernel.geodata_dir = Some(dir.to_path_buf());
    }

    // Kernel settings
    if let Some(mode) = get_str(root, "mode") {
        cfg.kernel.mode = match mode.to_ascii_lowercase().as_str() {
            "global" => KernelMode::Global,
            "direct" => KernelMode::Direct,
            _ => KernelMode::Rule,
        };
    }
    if let Some(v) = get_bool(root, "ipv6") {
        cfg.kernel.ipv6 = v;
    }
    if let Some(v) = get_bool(root, "tcp-concurrent") {
        cfg.kernel.tcp_concurrent = v;
    }
    if let Some(v) = get_bool(root, "unified-delay") {
        cfg.kernel.unified_delay = v;
    }
    if let Some(fpm) = get_str(root, "find-process-mode") {
        cfg.kernel.find_process_mode = match fpm.to_ascii_lowercase().as_str() {
            "always" => FindProcessMode::Always,
            "off" => FindProcessMode::Off,
            _ => FindProcessMode::Strict,
        };
    }
    if let Some(v) = get_bool(root, "allow-lan") {
        cfg.kernel.allow_lan = v;
    }
    if let Some(b) = get_str(root, "bind-address") {
        cfg.kernel.bind_address = b.to_string();
    }
    if let Some(lvl) = get_str(root, "log-level") {
        cfg.logging.level = match lvl.to_ascii_lowercase().as_str() {
            "silent" | "off" => "off".into(),
            "warning" => "warn".into(),
            other => other.into(),
        };
    }
    if let Some(v) = get_bool(root, "geodata-mode") {
        cfg.kernel.geodata_mode = v;
    }
    if let Some(v) = get_bool(root, "geo-auto-update") {
        cfg.kernel.geodata.auto_update = v;
    }
    if let Some(h) = get_u64(root, "geo-update-interval") {
        cfg.kernel.geodata.update_interval_hours = h.max(1);
    }
    if let Some(geox) = get_map(root, "geox-url") {
        if let Some(u) = get_str(geox, "mmdb").or_else(|| get_str(geox, "geoip")) {
            cfg.kernel.geodata.geoip_url = u.to_string();
        }
        if let Some(u) = get_str(geox, "geosite") {
            cfg.kernel.geodata.geosite_url = u.to_string();
        }
    }
    if let Some(iface) = get_str(root, "interface-name")
        && !iface.trim().is_empty()
    {
        cfg.kernel.interface_name = Some(iface.to_string());
    }
    if let Some(mark) = get_u64(root, "routing-mark") {
        cfg.kernel.routing_mark = Some(mark as u32);
    }
    cfg.kernel.authentication = parse_auth_list(&get_str_vec(root, "authentication"));
    cfg.kernel.lan_allowed_ips = get_str_vec(root, "lan-allowed-ips")
        .iter()
        .filter_map(|s| normalize_ip_net(s))
        .collect();
    cfg.kernel.lan_disallowed_ips = get_str_vec(root, "lan-disallowed-ips")
        .iter()
        .filter_map(|s| normalize_ip_net(s))
        .collect();
    cfg.kernel.skip_auth_prefixes = get_str_vec(root, "skip-auth-prefixes")
        .iter()
        .filter_map(|s| normalize_ip_net(s))
        .collect();

    // Profile persistence
    let mut store_selected = false;
    let mut store_fake_ip = false;
    if let Some(prof) = get_map(root, "profile") {
        store_selected = get_bool(prof, "store-selected").unwrap_or(false);
        store_fake_ip = get_bool(prof, "store-fake-ip").unwrap_or(false);
    }
    if store_selected {
        cfg.kernel.store_selected = Some(resolve_path("cache-selected.json", home_dir));
    }

    // External controller & IPC
    cfg.api.clash_compat = true;
    cfg.api.enable_ws = true;
    if let Some(ext_ctl) = get_str(root, "external-controller") {
        let trimmed = ext_ctl.trim();
        if !trimmed.is_empty() {
            let addr_str = if trimmed.starts_with(':') {
                format!("0.0.0.0{trimmed}")
            } else {
                trimmed.to_string()
            };
            match addr_str.parse::<SocketAddr>() {
                Ok(addr) => {
                    cfg.api.enabled = true;
                    cfg.api.listen = addr;
                }
                Err(e) => {
                    warnings.push(format!("invalid external-controller '{trimmed}': {e}"));
                }
            }
        }
    }
    if let Some(unix) = get_str(root, "external-controller-unix")
        && !unix.trim().is_empty()
    {
        cfg.api.unix_socket = Some(resolve_path(unix.trim(), home_dir));
    }
    if let Some(pipe) = get_str(root, "external-controller-pipe")
        && !pipe.trim().is_empty()
    {
        cfg.api.named_pipe = Some(pipe.trim().to_string());
    }
    if let Some(ui) = get_str(root, "external-ui")
        && !ui.trim().is_empty()
    {
        cfg.api.external_ui = Some(resolve_path(ui.trim(), home_dir));
    }
    if let Some(secret) = get_str(root, "secret")
        && !secret.is_empty()
    {
        cfg.api.secret = Some(secret.to_string());
    }

    // Inbounds from classic port keys
    let bind_ip = parse_bind_ip(&cfg.kernel.bind_address, cfg.kernel.allow_lan);
    let auth = cfg.kernel.authentication.clone();
    if let Some(p) = get_u64(root, "mixed-port")
        && p > 0
        && p <= u16::MAX as u64
    {
        cfg.inbounds.push(InboundConfig {
            tag: "mixed-in".into(),
            kind: InboundKind::Mixed {
                listen: SocketAddr::new(bind_ip, p as u16),
                users: auth.clone(),
                udp: true,
            },
        });
    }
    if let Some(p) = get_u64(root, "port")
        && p > 0
        && p <= u16::MAX as u64
    {
        cfg.inbounds.push(InboundConfig {
            tag: "http-in".into(),
            kind: InboundKind::Http {
                listen: SocketAddr::new(bind_ip, p as u16),
                users: auth.clone(),
            },
        });
    }
    if let Some(p) = get_u64(root, "socks-port")
        && p > 0
        && p <= u16::MAX as u64
    {
        cfg.inbounds.push(InboundConfig {
            tag: "socks-in".into(),
            kind: InboundKind::Socks5 {
                listen: SocketAddr::new(bind_ip, p as u16),
                users: auth.clone(),
                udp: true,
            },
        });
    }
    if let Some(p) = get_u64(root, "redir-port")
        && p > 0
        && p <= u16::MAX as u64
    {
        cfg.inbounds.push(InboundConfig {
            tag: "redir-in".into(),
            kind: InboundKind::Redirect {
                listen: SocketAddr::new(bind_ip, p as u16),
            },
        });
    }
    if let Some(p) = get_u64(root, "tproxy-port")
        && p > 0
        && p <= u16::MAX as u64
    {
        cfg.inbounds.push(InboundConfig {
            tag: "tproxy-in".into(),
            kind: InboundKind::Tproxy {
                listen: SocketAddr::new(bind_ip, p as u16),
                udp: true,
            },
        });
    }

    // TUN section
    if let Some(tun) = get_map(root, "tun")
        && get_bool(tun, "enable").unwrap_or(false)
    {
        let device = get_str(tun, "device").unwrap_or("Mihomo").to_string();
        let ipv4_cidr = get_str_vec(tun, "inet4-address")
            .first()
            .and_then(|s| s.parse::<Ipv4Net>().ok())
            .or_else(|| get_str(tun, "inet4-address").and_then(|s| s.parse::<Ipv4Net>().ok()))
            .unwrap_or_else(|| "198.18.0.1/30".parse().unwrap());
        let ipv6_cidr = get_str_vec(tun, "inet6-address")
            .first()
            .and_then(|s| s.parse::<Ipv6Net>().ok())
            .or_else(|| get_str(tun, "inet6-address").and_then(|s| s.parse::<Ipv6Net>().ok()));
        let mtu = get_u64(tun, "mtu").unwrap_or(1500).clamp(576, 65535) as u16;
        let auto_route = get_bool(tun, "auto-route").unwrap_or(true);
        let strict_route = get_bool(tun, "strict-route").unwrap_or(false);
        let stack = get_str(tun, "stack").unwrap_or("system").to_string();
        let dns_hijack = get_str_vec(tun, "dns-hijack");
        let auto_detect_interface = get_bool(tun, "auto-detect-interface").unwrap_or(true);
        let route_exclude_address = get_str_vec(tun, "route-exclude-address")
            .iter()
            .filter_map(|s| normalize_ip_net(s))
            .collect();
        cfg.inbounds.push(InboundConfig {
            tag: "tun-in".into(),
            kind: InboundKind::Tun {
                interface_name: device,
                ipv4_cidr,
                ipv6_cidr,
                mtu,
                auto_route,
                strict_route,
                stack,
                dns_hijack,
                auto_detect_interface,
                route_exclude_address,
            },
        });
    }

    // DNS & hosts
    cfg.dns.enabled = false;
    cfg.dns.listen = None;
    parse_hosts(root, &mut cfg.dns.hosts);
    if let Some(dns) = get_map(root, "dns") {
        let enabled = get_bool(dns, "enable").unwrap_or(false);
        cfg.dns.enabled = enabled;
        if let Some(listen_s) = get_str(dns, "listen")
            && !listen_s.trim().is_empty()
        {
            if let Ok(addr) = listen_s.trim().parse::<SocketAddr>() {
                cfg.dns.listen = Some(addr);
            } else if let Some(port_s) = listen_s.trim().strip_prefix(':')
                && let Ok(port) = port_s.parse::<u16>()
            {
                cfg.dns.listen = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
            }
        }
        if let Some(v) = get_bool(dns, "ipv6") {
            cfg.dns.strategy = if v {
                ResolveStrategy::PreferIpv4
            } else {
                ResolveStrategy::Ipv4Only
            };
        }
        parse_hosts(dns, &mut cfg.dns.hosts);
        if let Some(em) = get_str(dns, "enhanced-mode") {
            cfg.dns.fake_ip.enabled = em.eq_ignore_ascii_case("fake-ip");
        }
        if let Some(r4) = get_str(dns, "fake-ip-range")
            && let Some(net) = normalize_ipv4_net(r4)
        {
            cfg.dns.fake_ip.ipv4_cidr = net;
        }
        if let Some(r6) = get_str(dns, "fake-ip-range6")
            && let Some(net) = normalize_ipv6_net(r6)
        {
            cfg.dns.fake_ip.ipv6_cidr = Some(net);
        }
        let filters = get_str_vec(dns, "fake-ip-filter");
        if !filters.is_empty() {
            cfg.dns.fake_ip.skip_domains = filters;
        }
        if store_fake_ip {
            cfg.dns.fake_ip.persistence_path = Some(resolve_path("cache-fakeip.json", home_dir));
        }

        let mut upstream_idx = 0usize;
        let mut upstream_by_spec: HashMap<String, String> = HashMap::new();
        let mut register_upstream = |spec: &str| -> Option<String> {
            let trimmed = spec.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(tag) = upstream_by_spec.get(trimmed) {
                return Some(tag.clone());
            }
            if let Some(kind) = parse_dns_upstream_url(trimmed) {
                let tag = format!("dns-{upstream_idx}");
                upstream_idx += 1;
                let dialer_proxy = trimmed
                    .split_once('#')
                    .map(|(_, p)| p.trim())
                    .filter(|p| !p.is_empty() && !p.eq_ignore_ascii_case("direct") && *p != "h3")
                    .map(normalize_builtin_member);
                cfg.dns.upstreams.push(DnsUpstreamConfig {
                    tag: tag.clone(),
                    kind,
                    dialer_proxy,
                    timeout_ms: 4000,
                });
                upstream_by_spec.insert(trimmed.to_string(), tag.clone());
                Some(tag)
            } else {
                warnings.push(format!("unsupported DNS upstream '{trimmed}'"));
                None
            }
        };

        for spec in get_str_vec(dns, "nameserver") {
            if let Some(t) = register_upstream(&spec) {
                cfg.dns.default_upstreams.push(t);
            }
        }
        if cfg.dns.default_upstreams.is_empty() {
            for spec in get_str_vec(dns, "default-nameserver") {
                if let Some(t) = register_upstream(&spec) {
                    cfg.dns.default_upstreams.push(t);
                }
            }
        }
        for spec in get_str_vec(dns, "fallback") {
            if let Some(t) = register_upstream(&spec) {
                cfg.dns.fallback_upstreams.push(t);
            }
        }
        if let Some(policy_map) = get_map(dns, "nameserver-policy") {
            for (k, v) in policy_map {
                let Some(pattern) = k.as_str() else {
                    continue;
                };
                let specs: Vec<String> = if let Some(s) = v.as_str() {
                    vec![s.to_string()]
                } else if let Some(seq) = v.as_sequence() {
                    seq.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                } else {
                    Vec::new()
                };
                let mut tags = Vec::new();
                for s in specs {
                    if let Some(t) = register_upstream(&s) {
                        tags.push(t);
                    }
                }
                if !tags.is_empty() {
                    let domains: Vec<String> = pattern
                        .split(',')
                        .map(|d| d.trim().to_string())
                        .filter(|d| !d.is_empty() && !d.starts_with("geosite:") && !d.starts_with("rule-set:"))
                        .collect();
                    if !domains.is_empty() {
                        cfg.dns.policies.push(DnsPolicyRule {
                            domains,
                            upstreams: tags,
                        });
                    }
                }
            }
        }
        if let Some(ff) = get_map(dns, "fallback-filter") {
            let mut filter = DnsFallbackFilter::default();
            if get_bool(ff, "geoip").unwrap_or(true) {
                let code = get_str(ff, "geoip-code")
                    .unwrap_or("CN")
                    .to_ascii_uppercase();
                filter.geoip_countries.push(code);
            }
            for cidr_s in get_str_vec(ff, "ipcidr") {
                if let Some(net) = normalize_ip_net(&cidr_s) {
                    filter.ip_cidrs.push(net);
                }
            }
            filter.domains = get_str_vec(ff, "domain");
            cfg.dns.fallback_filter = Some(filter);
        }
    }

    // Sniffer
    if let Some(sn) = get_map(root, "sniffer") {
        cfg.sniffer.enabled = get_bool(sn, "enable").unwrap_or(false);
        if let Some(v) = get_bool(sn, "parse-pure-ip") {
            cfg.sniffer.parse_pure_ip = v;
        }
        if let Some(v) = get_bool(sn, "override-destination") {
            cfg.sniffer.override_destination = v;
        }
        let force = get_str_vec(sn, "force-domain");
        if !force.is_empty() {
            cfg.sniffer.force_domains = force;
        }
        let skip = get_str_vec(sn, "skip-domain");
        if !skip.is_empty() {
            cfg.sniffer.skip_domains = skip;
        }
        if let Some(protos) = get_map(sn, "sniff") {
            let mut enabled = Vec::new();
            for (k, _) in protos {
                if let Some(name) = k.as_str() {
                    match name.to_ascii_uppercase().as_str() {
                        "TLS" => enabled.push(SniffProtocol::Tls),
                        "HTTP" => enabled.push(SniffProtocol::Http),
                        "QUIC" => enabled.push(SniffProtocol::Quic),
                        _ => {}
                    }
                }
            }
            if !enabled.is_empty() {
                cfg.sniffer.protocols = enabled;
            }
        }
    }

    // Providers
    if let Some(pp) = get_map(root, "proxy-providers") {
        for (k, v) in pp {
            let (Some(tag), Some(m)) = (k.as_str(), v.as_mapping()) else {
                continue;
            };
            let ptype = get_str(m, "type").unwrap_or("http").to_ascii_lowercase();
            let path = get_str(m, "path").map(|p| resolve_path(p, home_dir));
            let source = if ptype == "file" {
                path.as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            } else {
                get_str(m, "url").unwrap_or("").to_string()
            };
            if source.is_empty() {
                warnings.push(format!("proxy provider '{tag}' has empty url/path"));
                continue;
            }
            cfg.providers.proxies.push(ProxyProviderConfig {
                tag: tag.to_string(),
                source,
                path,
                interval_secs: get_u64(m, "interval").unwrap_or(3600),
                filter: get_str(m, "filter").map(ToString::to_string),
                exclude_filter: get_str(m, "exclude-filter").map(ToString::to_string),
                insecure_tls: false,
            });
        }
    }
    if let Some(rp) = get_map(root, "rule-providers") {
        for (k, v) in rp {
            let (Some(tag), Some(m)) = (k.as_str(), v.as_mapping()) else {
                continue;
            };
            let ptype = get_str(m, "type").unwrap_or("http").to_ascii_lowercase();
            let path = get_str(m, "path").map(|p| resolve_path(p, home_dir));
            let source = if ptype == "file" {
                path.as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            } else {
                get_str(m, "url").unwrap_or("").to_string()
            };
            if source.is_empty() {
                continue;
            }
            let format = match get_str(m, "format")
                .unwrap_or("yaml")
                .to_ascii_lowercase()
                .as_str()
            {
                "nrs" => RuleSetFormat::Nrs,
                "text" => RuleSetFormat::Text,
                "mrs" => {
                    warnings.push(format!(
                        "rule provider '{tag}' uses .mrs binary format (not yet implemented)"
                    ));
                    RuleSetFormat::Text
                }
                _ => RuleSetFormat::Yaml,
            };
            let behavior = match get_str(m, "behavior")
                .unwrap_or("classical")
                .to_ascii_lowercase()
                .as_str()
            {
                "domain" => RuleSetBehavior::Domain,
                "ipcidr" => RuleSetBehavior::IpCidr,
                _ => RuleSetBehavior::Mixed,
            };
            cfg.providers.rules.push(RuleProviderConfig {
                tag: tag.to_string(),
                format,
                behavior,
                source,
                path,
                interval_secs: get_u64(m, "interval").unwrap_or(86_400),
                filter: None,
                exclude_filter: None,
                insecure_tls: false,
            });
        }
    }

    // Proxies
    let mut seen_outbounds = HashSet::new();
    let mut proxy_names = Vec::new();
    if let Some(proxies) = get_seq(root, "proxies") {
        for p in proxies {
            match parse_clash_proxy_value(p) {
                Some(ob) => {
                    if seen_outbounds.insert(ob.tag.clone()) {
                        proxy_names.push(ob.tag.clone());
                        cfg.outbounds.push(ob);
                    }
                }
                None => {
                    if let Some(name) = p.as_mapping().and_then(|m| get_str(m, "name")) {
                        let ptype = p
                            .as_mapping()
                            .and_then(|m| get_str(m, "type"))
                            .unwrap_or("unknown");
                        warnings.push(format!("skipped unsupported proxy '{name}' (type={ptype})"));
                    }
                }
            }
        }
    }

    // Validate known outbound/group tags so proxy-group members & rules don't dangle.
    let all_proxy_provider_tags: Vec<String> =
        cfg.providers.proxies.iter().map(|p| p.tag.clone()).collect();
    let mut group_names = Vec::new();
    if let Some(groups) = get_seq(root, "proxy-groups") {
        for g in groups {
            let Some(m) = g.as_mapping() else {
                continue;
            };
            let Some(tag) = get_str(m, "name") else {
                continue;
            };
            if !seen_outbounds.insert(tag.to_string()) {
                continue;
            }
            group_names.push(tag.to_string());
            let gtype = get_str(m, "type").unwrap_or("select").to_ascii_lowercase();
            let url = get_str(m, "url")
                .unwrap_or("https://www.gstatic.com/generate_204")
                .to_string();
            let interval_secs = get_u64(m, "interval").unwrap_or(300);
            let tolerance_ms = get_u64(m, "tolerance").unwrap_or(50);
            let mut members: Vec<String> = get_str_vec(m, "proxies")
                .into_iter()
                .map(|n| normalize_builtin_member(&n))
                .collect();
            let mut providers = get_str_vec(m, "use");
            if get_bool(m, "include-all").unwrap_or(false)
                || get_bool(m, "include-all-proxies").unwrap_or(false)
            {
                let mut seen: std::collections::HashSet<String> =
                    members.iter().cloned().collect();
                for pn in &proxy_names {
                    if seen.insert(pn.clone()) {
                        members.push(pn.clone());
                    }
                }
            }
            if get_bool(m, "include-all").unwrap_or(false)
                || get_bool(m, "include-all-providers").unwrap_or(false)
            {
                let mut seen: std::collections::HashSet<String> =
                    providers.iter().cloned().collect();
                for pt in &all_proxy_provider_tags {
                    if seen.insert(pt.clone()) {
                        providers.push(pt.clone());
                    }
                }
            }
            let kind = match gtype.as_str() {
                "url-test" | "urltest" => GroupKind::UrlTest {
                    url,
                    interval_secs,
                    tolerance_ms,
                },
                "fallback" => GroupKind::Fallback { url, interval_secs },
                "load-balance" => {
                    let strat = match get_str(m, "strategy")
                        .unwrap_or("consistent-hashing")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "round-robin" => LoadBalanceStrategy::RoundRobin,
                        _ => LoadBalanceStrategy::ConsistentHash,
                    };
                    GroupKind::LoadBalance {
                        strategy: strat,
                        url,
                        interval_secs,
                    }
                }
                "relay" => {
                    warnings.push(format!(
                        "group '{tag}' uses legacy 'relay' type; mapping to selector"
                    ));
                    GroupKind::Selector { default: None }
                }
                _ => GroupKind::Selector { default: None },
            };
            cfg.groups.push(GroupConfig {
                tag: tag.to_string(),
                kind,
                members,
                providers,
                filter_regex: get_str(m, "filter").map(ToString::to_string),
                exclude_filter: get_str(m, "exclude-filter").map(ToString::to_string),
                hidden: get_bool(m, "hidden").unwrap_or(false),
                icon: get_str(m, "icon").map(ToString::to_string),
                expected_status: m.get(Value::String("expected-status".into())).and_then(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                }),
                lazy: get_bool(m, "lazy").unwrap_or(false),
                disable_udp: get_bool(m, "disable-udp").unwrap_or(false),
            });
        }
    }

    // Prune dns upstream dialer_proxy references to unknown proxies (emit warning).
    for up in &mut cfg.dns.upstreams {
        if let Some(dp) = up.dialer_proxy.clone()
            && !seen_outbounds.contains(&dp)
            && !matches!(
                dp.to_ascii_lowercase().as_str(),
                "direct" | "reject" | "reject_drop" | "dns"
            )
        {
            warnings.push(format!(
                "dns upstream '{}' dialer_proxy '{dp}' not found; ignoring",
                up.tag
            ));
            up.dialer_proxy = None;
        }
    }

    // Ensure built-in GLOBAL selector group exists for Mihomo `mode: global` compatibility.
    if !seen_outbounds.contains("GLOBAL") {
        let mut global_members = Vec::new();
        global_members.push("direct".to_string());
        global_members.push("reject".to_string());
        for gn in &group_names {
            global_members.push(gn.clone());
        }
        for pn in &proxy_names {
            global_members.push(pn.clone());
        }
        cfg.groups.push(GroupConfig {
            tag: "GLOBAL".into(),
            kind: GroupKind::Selector {
                default: Some("direct".into()),
            },
            members: global_members,
            providers: Vec::new(),
            filter_regex: None,
            exclude_filter: None,
            hidden: false,
            icon: None,
            expected_status: None,
            lazy: false,
            disable_udp: false,
        });
        seen_outbounds.insert("GLOBAL".into());
    }
    cfg.kernel.default_outbound = Some("GLOBAL".into());

    // Keep only valid members on groups and ensure selector default is valid.
    for g in &mut cfg.groups {
        g.members.retain(|m| {
            let keep = seen_outbounds.contains(m)
                || matches!(
                    m.to_ascii_lowercase().as_str(),
                    "direct" | "reject" | "reject_drop" | "dns"
                );
            if !keep {
                warnings.push(format!(
                    "group '{}' dropped unknown member '{m}'",
                    g.tag
                ));
            }
            keep
        });
    }

    // Sub-rules
    if let Some(sub_map) = get_map(root, "sub-rules") {
        for (k, v) in sub_map {
            let (Some(name), Some(seq)) = (k.as_str(), v.as_sequence()) else {
                continue;
            };
            let mut list = Vec::new();
            for item in seq {
                if let Some(s) = item.as_str() {
                    match parse_clash_rule(s) {
                        Ok(r) => list.push(r),
                        Err(e) => warnings.push(format!("sub-rule '{name}' skipped invalid '{s}': {e}")),
                    }
                }
            }
            cfg.sub_rules.insert(name.to_string(), list);
        }
    }

    // Main rules
    if let Some(rules) = get_seq(root, "rules") {
        for item in rules {
            let Some(s) = item.as_str() else {
                continue;
            };
            match parse_clash_rule(s) {
                Ok(mut r) => {
                    if let RuleAction::Outbound(tag) = &r.action
                        && !seen_outbounds.contains(tag)
                        && !matches!(
                            tag.to_ascii_lowercase().as_str(),
                            "direct" | "reject" | "reject_drop" | "dns"
                        )
                    {
                        warnings.push(format!(
                            "rule '{s}' references unknown target '{tag}'; falling back to direct"
                        ));
                        r.action = RuleAction::Direct;
                    }
                    cfg.rules.push(r);
                }
                Err(e) => warnings.push(format!("skipped invalid rule '{s}': {e}")),
            }
        }
    }

    // Filter out sub-rules referencing missing sub-rule names.
    let valid_sub_names: HashSet<String> = cfg.sub_rules.keys().cloned().collect();
    let fix_sub = |list: &mut Vec<RuleConfig>, warnings: &mut Vec<String>| {
        for r in list.iter_mut() {
            if let RuleAction::SubRule(name) = &r.action
                && !valid_sub_names.contains(name)
            {
                warnings.push(format!(
                    "rule references unknown sub-rule '{name}'; falling back to direct"
                ));
                r.action = RuleAction::Direct;
            }
        }
    };
    fix_sub(&mut cfg.rules, &mut warnings);
    for list in cfg.sub_rules.values_mut() {
        fix_sub(list, &mut warnings);
    }

    Ok((cfg, warnings))
}

fn parse_hosts(map: &serde_yaml_ng::Mapping, out: &mut HashMap<String, Vec<IpAddr>>) {
    let Some(hosts) = get_map(map, "hosts") else {
        return;
    };
    for (k, v) in hosts {
        let Some(host) = k.as_str() else {
            continue;
        };
        let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut ips = Vec::new();
        if let Some(s) = v.as_str() {
            if let Ok(ip) = s.trim().parse::<IpAddr>() {
                ips.push(ip);
            }
        } else if let Some(seq) = v.as_sequence() {
            for item in seq {
                if let Some(s) = item.as_str()
                    && let Ok(ip) = s.trim().parse::<IpAddr>()
                {
                    ips.push(ip);
                }
            }
        }
        if !ips.is_empty() {
            out.insert(norm, ips);
        }
    }
}

fn parse_dns_upstream_url(raw: &str) -> Option<DnsUpstreamKind> {
    let spec = raw.split('#').next().unwrap_or(raw).trim();
    if spec.eq_ignore_ascii_case("system") {
        return Some(DnsUpstreamKind::System);
    }
    if spec.starts_with("dhcp://") {
        return Some(DnsUpstreamKind::System);
    }
    if let Some(rest) = spec.strip_prefix("udp://") {
        let addr = parse_dns_socket_addr(rest, 53)?;
        return Some(DnsUpstreamKind::Udp { address: addr });
    }
    if let Some(rest) = spec.strip_prefix("tcp://") {
        let addr = parse_dns_socket_addr(rest, 53)?;
        return Some(DnsUpstreamKind::Tcp { address: addr });
    }
    if let Some(rest) = spec.strip_prefix("tls://") {
        let (host, port) = parse_host_port_default(rest, 853)?;
        let ip = host.parse::<IpAddr>().ok()?;
        return Some(DnsUpstreamKind::DoT {
            address: SocketAddr::new(ip, port),
            server_name: host,
            insecure: false,
        });
    }
    if let Some(rest) = spec.strip_prefix("quic://") {
        let (host, port) = parse_host_port_default(rest, 853)?;
        let ip = host.parse::<IpAddr>().ok()?;
        return Some(DnsUpstreamKind::DoQ {
            address: SocketAddr::new(ip, port),
            server_name: host,
            insecure: false,
        });
    }
    if spec.starts_with("https://") || spec.starts_with("http://") {
        return Some(DnsUpstreamKind::DoH {
            url: spec.to_string(),
            server_name: None,
            insecure: false,
        });
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Some(DnsUpstreamKind::Udp {
            address: SocketAddr::new(ip, 53),
        });
    }
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Some(DnsUpstreamKind::Udp { address: addr });
    }
    None
}

fn parse_dns_socket_addr(s: &str, default_port: u16) -> Option<SocketAddr> {
    let (host, port) = parse_host_port_default(s, default_port)?;
    let ip = host.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(ip, port))
}

fn parse_host_port_default(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        if let Some(p) = tail.strip_prefix(':') {
            return Some((ip.to_string(), p.parse().ok()?));
        }
        return Some((ip.to_string(), default_port));
    }
    if let Some((host, port_s)) = s.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_s.parse::<u16>()
    {
        return Some((host.to_string(), port));
    }
    Some((s.to_string(), default_port))
}

fn parse_transport_config(m: &serde_yaml_ng::Mapping) -> TransportConfig {
    let network = get_str(m, "network").unwrap_or("tcp").to_ascii_lowercase();
    match network.as_str() {
        "ws" => {
            let opts = get_map(m, "ws-opts");
            let path = opts
                .and_then(|o| get_str(o, "path"))
                .unwrap_or("/")
                .to_string();
            let mut headers = HashMap::new();
            if let Some(hm) = opts.and_then(|o| get_map(o, "headers")) {
                for (k, v) in hm {
                    if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                        headers.insert(ks.to_string(), vs.to_string());
                    }
                }
            }
            let max_early_data = opts
                .and_then(|o| get_u64(o, "max-early-data"))
                .unwrap_or(0) as usize;
            let early_data_header_name = opts
                .and_then(|o| get_str(o, "early-data-header-name"))
                .map(ToString::to_string);
            TransportConfig::Ws {
                path,
                headers,
                max_early_data,
                early_data_header_name,
            }
        }
        "grpc" => {
            let service_name = get_map(m, "grpc-opts")
                .and_then(|o| get_str(o, "grpc-service-name"))
                .unwrap_or("GunService")
                .to_string();
            TransportConfig::Grpc { service_name }
        }
        "httpupgrade" => {
            let opts = get_map(m, "httpupgrade-opts");
            let path = opts
                .and_then(|o| get_str(o, "path"))
                .unwrap_or("/")
                .to_string();
            let host = opts
                .and_then(|o| get_str(o, "host"))
                .map(ToString::to_string);
            TransportConfig::HttpUpgrade { path, host }
        }
        _ => TransportConfig::Tcp,
    }
}

fn parse_tls_config(m: &serde_yaml_ng::Mapping, default_enabled: bool) -> TlsConfig {
    let enabled = get_bool(m, "tls").unwrap_or(default_enabled);
    let server_name = get_str(m, "servername")
        .or_else(|| get_str(m, "sni"))
        .map(ToString::to_string);
    let insecure = get_bool(m, "skip-cert-verify").unwrap_or(false);
    let alpn = get_str_vec(m, "alpn");
    let ca_cert_path = get_str(m, "ca").map(PathBuf::from);
    let reality = get_map(m, "reality-opts").and_then(|r| {
        let public_key = get_str(r, "public-key")?.to_string();
        let short_id = get_str(r, "short-id").unwrap_or("").to_string();
        Some(RealityConfig {
            public_key,
            short_id,
        })
    });
    TlsConfig {
        enabled: enabled || reality.is_some(),
        server_name,
        insecure,
        alpn,
        ca_cert_path,
        reality,
    }
}

fn parse_smux_config(m: &serde_yaml_ng::Mapping) -> Option<MuxConfig> {
    let s = get_map(m, "smux")?;
    let enabled = get_bool(s, "enabled").unwrap_or(false);
    if !enabled {
        return None;
    }
    Some(MuxConfig {
        enabled: true,
        protocol: get_str(s, "protocol").unwrap_or("smux").to_string(),
        max_connections: get_u64(s, "max-connections").unwrap_or(4) as usize,
        min_streams: get_u64(s, "min-streams").unwrap_or(4) as usize,
        max_streams: get_u64(s, "max-streams").unwrap_or(0) as usize,
        padding: get_bool(s, "padding").unwrap_or(false),
    })
}

/// Parses a single Clash/Mihomo YAML proxy entry into an [`OutboundConfig`].
///
/// Shared between Mihomo config loading and `nebula-provider`'s Clash subscription parser.
pub fn parse_clash_proxy_value(v: &Value) -> Option<OutboundConfig> {
    let m = v.as_mapping()?;
    let tag = get_str(m, "name")?.to_string();
    let ptype = get_str(m, "type")?.to_ascii_lowercase();
    let server = get_str(m, "server").unwrap_or("").to_string();
    let port = get_u64(m, "port").unwrap_or(0) as u16;

    let common = OutboundCommon {
        dialer_proxy: get_str(m, "dialer-proxy").map(normalize_builtin_member),
        interface: get_str(m, "interface-name").map(ToString::to_string),
        routing_mark: get_u64(m, "routing-mark").map(|x| x as u32),
        udp: get_bool(m, "udp").unwrap_or(true),
        mux: parse_smux_config(m),
    };

    let kind = match ptype.as_str() {
        "direct" => OutboundKind::Direct,
        "reject" => OutboundKind::Reject,
        "reject-drop" | "reject_drop" => OutboundKind::RejectDrop,
        "dns" => OutboundKind::Dns,
        "ss" | "shadowsocks" => OutboundKind::Shadowsocks {
            server,
            port,
            method: get_str(m, "cipher").unwrap_or("").into(),
            password: get_str(m, "password").unwrap_or("").into(),
        },
        "trojan" => OutboundKind::Trojan {
            server,
            port,
            password: get_str(m, "password").unwrap_or("").into(),
            tls: parse_tls_config(m, true),
            transport: parse_transport_config(m),
        },
        "vmess" => OutboundKind::Vmess {
            server,
            port,
            uuid: get_str(m, "uuid").unwrap_or("").into(),
            cipher: get_str(m, "cipher").unwrap_or("auto").into(),
            tls: parse_tls_config(m, false),
            transport: parse_transport_config(m),
        },
        "vless" => OutboundKind::Vless {
            server,
            port,
            uuid: get_str(m, "uuid").unwrap_or("").into(),
            flow: get_str(m, "flow").map(ToString::to_string),
            tls: parse_tls_config(m, false),
            transport: parse_transport_config(m),
        },
        "hysteria2" => OutboundKind::Hysteria2 {
            server,
            port,
            password: get_str(m, "password").unwrap_or("").into(),
            up_mbps: parse_bandwidth_mbps(m.get(Value::String("up".into()))),
            down_mbps: parse_bandwidth_mbps(m.get(Value::String("down".into()))),
            obfs_password: get_str(m, "obfs-password").map(ToString::to_string),
            tls: parse_tls_config(m, true),
        },
        "tuic" => OutboundKind::Tuic {
            server,
            port,
            uuid: get_str(m, "uuid").unwrap_or("").into(),
            password: get_str(m, "password").unwrap_or("").into(),
            udp_relay_mode: get_str(m, "udp-relay-mode").unwrap_or("native").into(),
            congestion_control: get_str(m, "congestion-controller").unwrap_or("bbr").into(),
            reduce_rtt: get_bool(m, "reduce-rtt").unwrap_or(false),
            tls: parse_tls_config(m, true),
        },
        "wireguard" => {
            let mut addresses = Vec::new();
            if let Some(ip4) = get_str(m, "ip")
                && let Ok(net) = if ip4.contains('/') {
                    ip4.parse::<IpNet>()
                } else {
                    format!("{ip4}/32").parse::<IpNet>()
                }
            {
                addresses.push(net);
            }
            if let Some(ip6) = get_str(m, "ipv6")
                && let Ok(net) = if ip6.contains('/') {
                    ip6.parse::<IpNet>()
                } else {
                    format!("{ip6}/128").parse::<IpNet>()
                }
            {
                addresses.push(net);
            }
            let mut reserved = [0u8; 3];
            if let Some(seq) = get_seq(m, "reserved") {
                for (i, item) in seq.iter().take(3).enumerate() {
                    if let Some(b) = item.as_u64() {
                        reserved[i] = b as u8;
                    }
                }
            }
            let (wg_server, wg_port, wg_pub, wg_psk) = if let Some(peer) =
                get_seq(m, "peers").and_then(|s| s.first()).and_then(Value::as_mapping)
            {
                (
                    get_str(peer, "server").unwrap_or(&server).to_string(),
                    get_u64(peer, "port").unwrap_or(port as u64) as u16,
                    get_str(peer, "public-key")
                        .or_else(|| get_str(m, "public-key"))
                        .unwrap_or("")
                        .to_string(),
                    get_str(peer, "pre-shared-key")
                        .or_else(|| get_str(m, "pre-shared-key"))
                        .map(ToString::to_string),
                )
            } else {
                (
                    server,
                    port,
                    get_str(m, "public-key").unwrap_or("").to_string(),
                    get_str(m, "pre-shared-key").map(ToString::to_string),
                )
            };
            OutboundKind::WireGuard {
                server: wg_server,
                port: wg_port,
                private_key: get_str(m, "private-key").unwrap_or("").into(),
                public_key: wg_pub,
                preshared_key: wg_psk,
                addresses,
                mtu: get_u64(m, "mtu").unwrap_or(1420) as u16,
                reserved,
            }
        }
        "ssh" => OutboundKind::Ssh {
            server,
            port,
            user: get_str(m, "username").unwrap_or("root").into(),
            password: get_str(m, "password").map(ToString::to_string),
            private_key_path: get_str(m, "private-key").map(PathBuf::from),
        },
        "socks5" => OutboundKind::Socks5 {
            server,
            port,
            username: get_str(m, "username").map(ToString::to_string),
            password: get_str(m, "password").map(ToString::to_string),
            tls: parse_tls_config(m, false),
        },
        "http" => OutboundKind::Http {
            server,
            port,
            username: get_str(m, "username").map(ToString::to_string),
            password: get_str(m, "password").map(ToString::to_string),
            tls: parse_tls_config(m, false),
        },
        "anytls" => OutboundKind::AnyTls {
            server,
            port,
            password: get_str(m, "password").unwrap_or("").into(),
            idle_session_check_interval_secs: get_u64(m, "idle-session-check-interval")
                .unwrap_or(30),
            idle_session_timeout_secs: get_u64(m, "idle-session-timeout").unwrap_or(30),
            min_idle_session: get_u64(m, "min-idle-session").unwrap_or(0) as usize,
            tls: parse_tls_config(m, true),
        },
        "snell" => {
            let obfs = get_map(m, "obfs-opts");
            OutboundKind::Snell {
                server,
                port,
                psk: get_str(m, "psk").unwrap_or("").into(),
                version: get_u64(m, "version").unwrap_or(4) as u8,
                obfs_mode: obfs
                    .and_then(|o| get_str(o, "mode"))
                    .map(ToString::to_string),
                obfs_host: obfs
                    .and_then(|o| get_str(o, "host"))
                    .map(ToString::to_string),
            }
        }
        "mieru" => OutboundKind::Mieru {
            server,
            port,
            port_range: get_str(m, "port-range").map(ToString::to_string),
            username: get_str(m, "username").unwrap_or("").into(),
            password: get_str(m, "password").unwrap_or("").into(),
            transport: get_str(m, "transport").unwrap_or("TCP").into(),
            multiplexing: get_str(m, "multiplexing")
                .unwrap_or("MULTIPLEXING_LOW")
                .into(),
        },
        _ => return None,
    };

    Some(OutboundConfig { tag, common, kind })
}
