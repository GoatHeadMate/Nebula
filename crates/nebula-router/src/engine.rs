//! Immutable compiled routing engine with lazy DNS resolution, sub-rules, and `explain()`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use nebula_config::{KernelMode, NebulaConfig, PortSpec, RuleAction, RuleConfig, RuleMatcher};
use nebula_core::{
    DnsResolver, NebulaError, Network, ResolveStrategy, Result, SessionMetadata, SniffProtocol,
    TargetAddr, normalize_domain,
};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::geo::{GeoIpDb, GeoSiteDb};
use crate::ruleset::CompiledRuleSet;

const MAX_SUB_RULE_DEPTH: usize = 16;

/// Single step captured while evaluating a route in [`CompiledRouter::explain`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainStep {
    /// Active rule chain (`"main"` or sub-rule name).
    pub chain: String,
    /// Rule index within the chain.
    pub index: usize,
    /// Human-readable rule matcher expression.
    pub rule: String,
    /// Whether this rule matched.
    pub matched: bool,
    /// Target action if matched.
    pub action: Option<String>,
    /// Optional note explaining DNS resolution or skip behavior.
    pub note: Option<String>,
}

/// Final routing decision produced by [`CompiledRouter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    /// Selected action.
    pub action: RuleAction,
    /// Index of the matched rule within its chain, if any.
    pub matched_rule_index: Option<usize>,
    /// Human-readable description of the matched rule.
    pub matched_rule_desc: String,
    /// Sequence of sub-rule names traversed before terminating.
    pub sub_rule_chain: Vec<String>,
    /// Any IPs resolved lazily during rule evaluation.
    pub resolved_ips: Vec<IpAddr>,
    /// Detailed evaluation trace populated by `explain()` (empty in fast path).
    pub trace: Vec<ExplainStep>,
}

/// Dry-run query input accepted by [`CompiledRouter::explain`].
#[derive(Debug, Clone)]
pub struct ExplainQuery {
    /// Target domain/IP and port.
    pub host: TargetAddr,
    /// Transport network.
    pub network: Network,
    /// Optional client source IP.
    pub src_ip: Option<IpAddr>,
    /// Optional client source port.
    pub src_port: Option<u16>,
    /// Optional inbound listener tag.
    pub inbound: Option<String>,
    /// Optional local process name.
    pub process_name: Option<String>,
    /// Optional local process executable path.
    pub process_path: Option<String>,
    /// Optional socket owner UID.
    pub uid: Option<u32>,
    /// Optional sniffed protocol.
    pub sniffed_protocol: Option<SniffProtocol>,
}

impl ExplainQuery {
    /// Builds a dry-run query from an active [`SessionMetadata`].
    pub fn from_metadata(meta: &SessionMetadata) -> Self {
        Self {
            host: meta.effective_target(),
            network: meta.network,
            src_ip: Some(meta.src_addr.ip()),
            src_port: Some(meta.src_addr.port()),
            inbound: Some(meta.inbound_tag.clone()),
            process_name: meta.process.as_ref().and_then(|p| p.name.clone()),
            process_path: meta.process.as_ref().and_then(|p| p.path.clone()),
            uid: meta.process.as_ref().and_then(|p| p.uid),
            sniffed_protocol: meta.sniff.as_ref().map(|s| s.protocol),
        }
    }
}

enum CompiledMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    IpCidr(ipnet::IpNet),
    SrcIpCidr(ipnet::IpNet),
    GeoIp(String),
    GeoSite(String),
    RuleSet(String),
    Port(PortSpec),
    SrcPort(PortSpec),
    Network(Network),
    Inbound(String),
    ProcessName(String),
    ProcessPath(String),
    Uid(u32),
    SniffedProtocol(SniffProtocol),
    And(Vec<CompiledMatcher>),
    Or(Vec<CompiledMatcher>),
    Not(Box<CompiledMatcher>),
    MatchAll,
}

impl CompiledMatcher {
    fn compile(matcher: &RuleMatcher) -> Result<Self> {
        Ok(match matcher {
            RuleMatcher::Domain(v) => Self::Domain(normalize_domain(v)),
            RuleMatcher::DomainSuffix(v) => {
                let norm = normalize_domain(
                    v.trim()
                        .strip_prefix("+.")
                        .or_else(|| v.trim().strip_prefix("*."))
                        .or_else(|| v.trim().strip_prefix('.'))
                        .unwrap_or(v.trim()),
                );
                Self::DomainSuffix(norm)
            }
            RuleMatcher::DomainKeyword(v) => Self::DomainKeyword(v.trim().to_ascii_lowercase()),
            RuleMatcher::DomainRegex(p) => Self::DomainRegex(
                Regex::new(p)
                    .map_err(|e| NebulaError::Route(format!("invalid domain_regex '{p}': {e}")))?,
            ),
            RuleMatcher::IpCidr(c) => Self::IpCidr(*c),
            RuleMatcher::SrcIpCidr(c) => Self::SrcIpCidr(*c),
            RuleMatcher::GeoIp(code) => Self::GeoIp(code.trim().to_ascii_uppercase()),
            RuleMatcher::GeoSite(cat) => Self::GeoSite(cat.trim().to_ascii_lowercase()),
            RuleMatcher::RuleSet(tag) => Self::RuleSet(tag.clone()),
            RuleMatcher::Port(spec) => Self::Port(*spec),
            RuleMatcher::SrcPort(spec) => Self::SrcPort(*spec),
            RuleMatcher::Network(net) => Self::Network(*net),
            RuleMatcher::Inbound(tag) => Self::Inbound(tag.clone()),
            RuleMatcher::ProcessName(name) => Self::ProcessName(name.to_ascii_lowercase()),
            RuleMatcher::ProcessPath(path) => Self::ProcessPath(path.to_ascii_lowercase()),
            RuleMatcher::Uid(uid) => Self::Uid(*uid),
            RuleMatcher::SniffedProtocol(proto) => Self::SniffedProtocol(*proto),
            RuleMatcher::And(items) => {
                let compiled = items
                    .iter()
                    .map(Self::compile)
                    .collect::<Result<Vec<_>>>()?;
                Self::And(compiled)
            }
            RuleMatcher::Or(items) => {
                let compiled = items
                    .iter()
                    .map(Self::compile)
                    .collect::<Result<Vec<_>>>()?;
                Self::Or(compiled)
            }
            RuleMatcher::Not(inner) => Self::Not(Box::new(Self::compile(inner)?)),
            RuleMatcher::MatchAll => Self::MatchAll,
        })
    }

    fn needs_ip(&self, rule_sets: &HashMap<String, Arc<CompiledRuleSet>>) -> bool {
        match self {
            Self::IpCidr(_) | Self::GeoIp(_) => true,
            Self::RuleSet(tag) => rule_sets.get(tag).is_some_and(|s| s.has_ips),
            Self::And(items) | Self::Or(items) => items.iter().any(|m| m.needs_ip(rule_sets)),
            Self::Not(inner) => inner.needs_ip(rule_sets),
            _ => false,
        }
    }
}

struct CompiledRule {
    matcher: CompiledMatcher,
    desc: String,
    action: RuleAction,
    no_resolve: bool,
}

/// Compiled routing table supporting lazy DNS, GeoIP/GeoSite, rule-sets, sub-rules, and tracing.
pub struct CompiledRouter {
    mode: AtomicU8,
    default_outbound: String,
    main_rules: Vec<CompiledRule>,
    sub_rules: HashMap<String, Vec<CompiledRule>>,
    rule_sets: HashMap<String, Arc<CompiledRuleSet>>,
    geoip: Option<Arc<GeoIpDb>>,
    geosite: Option<Arc<GeoSiteDb>>,
}

fn encode_mode(mode: KernelMode) -> u8 {
    match mode {
        KernelMode::Rule => 0,
        KernelMode::Global => 1,
        KernelMode::Direct => 2,
    }
}

fn decode_mode(val: u8) -> KernelMode {
    match val {
        1 => KernelMode::Global,
        2 => KernelMode::Direct,
        _ => KernelMode::Rule,
    }
}

impl CompiledRouter {
    /// Compiles a router from [`NebulaConfig`] and optional loaded rule-set / Geo databases.
    pub fn compile(
        config: &NebulaConfig,
        rule_sets: HashMap<String, Arc<CompiledRuleSet>>,
        geoip: Option<Arc<GeoIpDb>>,
        geosite: Option<Arc<GeoSiteDb>>,
    ) -> Result<Self> {
        let main_rules = compile_rule_list(&config.rules)?;
        let mut sub_rules = HashMap::new();
        for (name, list) in &config.sub_rules {
            sub_rules.insert(name.clone(), compile_rule_list(list)?);
        }
        let default_outbound = config
            .kernel
            .default_outbound
            .clone()
            .unwrap_or_else(|| "direct".into());

        Ok(Self {
            mode: AtomicU8::new(encode_mode(config.kernel.mode)),
            default_outbound,
            main_rules,
            sub_rules,
            rule_sets,
            geoip,
            geosite,
        })
    }

    /// Returns the active routing mode (`rule`, `global`, or `direct`).
    pub fn mode(&self) -> KernelMode {
        decode_mode(self.mode.load(Ordering::Relaxed))
    }

    /// Atomically updates the active routing mode without rebuilding the routing table.
    pub fn set_mode(&self, mode: KernelMode) {
        self.mode.store(encode_mode(mode), Ordering::Relaxed);
    }

    /// Evaluates an active [`SessionMetadata`] returning the routing decision.
    pub async fn match_session(
        &self,
        meta: &SessionMetadata,
        resolver: Option<&dyn DnsResolver>,
    ) -> Result<RouteDecision> {
        let query = ExplainQuery::from_metadata(meta);
        self.evaluate(&query, resolver, false).await
    }

    /// Evaluates a dry-run [`ExplainQuery`] and returns a step-by-step evaluation trace.
    pub async fn explain(
        &self,
        query: &ExplainQuery,
        resolver: Option<&dyn DnsResolver>,
    ) -> Result<RouteDecision> {
        self.evaluate(query, resolver, true).await
    }

    async fn evaluate(
        &self,
        query: &ExplainQuery,
        resolver: Option<&dyn DnsResolver>,
        record_trace: bool,
    ) -> Result<RouteDecision> {
        match self.mode() {
            KernelMode::Direct => {
                return Ok(RouteDecision {
                    action: RuleAction::Direct,
                    matched_rule_index: None,
                    matched_rule_desc: "mode:direct".into(),
                    sub_rule_chain: Vec::new(),
                    resolved_ips: Vec::new(),
                    trace: Vec::new(),
                });
            }
            KernelMode::Global => {
                return Ok(RouteDecision {
                    action: RuleAction::Outbound(self.default_outbound.clone()),
                    matched_rule_index: None,
                    matched_rule_desc: "mode:global".into(),
                    sub_rule_chain: Vec::new(),
                    resolved_ips: Vec::new(),
                    trace: Vec::new(),
                });
            }
            KernelMode::Rule => {}
        }

        let domain = query.host.as_domain().map(normalize_domain);
        let mut known_ips: Vec<IpAddr> = query.host.as_ip().into_iter().collect();
        let mut dns_attempted = false;
        let mut sub_rule_chain = Vec::new();
        let mut trace = Vec::new();

        let mut current_chain_name = "main".to_string();
        let mut current_rules = &self.main_rules;

        for _depth in 0..MAX_SUB_RULE_DEPTH {
            let mut jumped = false;

            for (idx, rule) in current_rules.iter().enumerate() {
                let mut note = None;
                let needs_ip = rule.matcher.needs_ip(&self.rule_sets);
                if needs_ip && known_ips.is_empty() {
                    if rule.no_resolve {
                        note = Some("skipped DNS (no_resolve)".into());
                    } else if !dns_attempted
                        && let Some(dom) = domain.as_deref()
                        && let Some(dns) = resolver
                    {
                        dns_attempted = true;
                        match dns.resolve_ips(dom, ResolveStrategy::PreferIpv4).await {
                            Ok(ips) => {
                                note = Some(format!("lazy resolved {dom} -> {ips:?}"));
                                known_ips = ips;
                            }
                            Err(e) => {
                                note = Some(format!("lazy DNS failed for {dom}: {e}"));
                            }
                        }
                    }
                }

                let matched =
                    self.eval_matcher(&rule.matcher, query, domain.as_deref(), &known_ips);

                if record_trace {
                    trace.push(ExplainStep {
                        chain: current_chain_name.clone(),
                        index: idx,
                        rule: rule.desc.clone(),
                        matched,
                        action: matched.then(|| rule.action.to_string()),
                        note,
                    });
                }

                if matched {
                    if let RuleAction::SubRule(next_name) = &rule.action {
                        let next_rules = self.sub_rules.get(next_name).ok_or_else(|| {
                            NebulaError::Route(format!("unknown sub_rule '{next_name}'"))
                        })?;
                        sub_rule_chain.push(next_name.clone());
                        current_chain_name = next_name.clone();
                        current_rules = next_rules;
                        jumped = true;
                        break;
                    }
                    return Ok(RouteDecision {
                        action: rule.action.clone(),
                        matched_rule_index: Some(idx),
                        matched_rule_desc: rule.desc.clone(),
                        sub_rule_chain,
                        resolved_ips: known_ips,
                        trace,
                    });
                }
            }

            if !jumped {
                break;
            }
        }

        // Default fallback when no rule matches.
        Ok(RouteDecision {
            action: if self.default_outbound.eq_ignore_ascii_case("direct") {
                RuleAction::Direct
            } else {
                RuleAction::Outbound(self.default_outbound.clone())
            },
            matched_rule_index: None,
            matched_rule_desc: "default_fallback".into(),
            sub_rule_chain,
            resolved_ips: known_ips,
            trace,
        })
    }

    fn eval_matcher(
        &self,
        matcher: &CompiledMatcher,
        query: &ExplainQuery,
        domain: Option<&str>,
        known_ips: &[IpAddr],
    ) -> bool {
        match matcher {
            CompiledMatcher::Domain(expected) => domain.is_some_and(|d| d == expected),
            CompiledMatcher::DomainSuffix(suffix) => {
                domain.is_some_and(|d| d == suffix || d.ends_with(&format!(".{suffix}")))
            }
            CompiledMatcher::DomainKeyword(kw) => domain.is_some_and(|d| d.contains(kw)),
            CompiledMatcher::DomainRegex(re) => domain.is_some_and(|d| re.is_match(d)),
            CompiledMatcher::IpCidr(cidr) => known_ips.iter().any(|ip| cidr.contains(ip)),
            CompiledMatcher::SrcIpCidr(cidr) => query.src_ip.is_some_and(|ip| cidr.contains(&ip)),
            CompiledMatcher::GeoIp(code) => {
                if let Some(db) = &self.geoip {
                    known_ips
                        .iter()
                        .any(|ip| db.lookup_country(*ip).as_deref() == Some(code.as_str()))
                } else {
                    false
                }
            }
            CompiledMatcher::GeoSite(category) => match (domain, &self.geosite) {
                (Some(dom), Some(db)) => db.matches(category, dom),
                _ => false,
            },
            CompiledMatcher::RuleSet(tag) => {
                let Some(set) = self.rule_sets.get(tag) else {
                    return false;
                };
                domain.is_some_and(|d| set.matches_domain(d))
                    || known_ips.iter().any(|ip| set.matches_ip(*ip))
            }
            CompiledMatcher::Port(spec) => spec.matches(query.host.port),
            CompiledMatcher::SrcPort(spec) => query.src_port.is_some_and(|p| spec.matches(p)),
            CompiledMatcher::Network(net) => query.network == *net,
            CompiledMatcher::Inbound(tag) => query.inbound.as_deref() == Some(tag.as_str()),
            CompiledMatcher::ProcessName(expected) => query
                .process_name
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase() == *expected),
            CompiledMatcher::ProcessPath(expected) => query
                .process_path
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(expected)),
            CompiledMatcher::Uid(uid) => query.uid == Some(*uid),
            CompiledMatcher::SniffedProtocol(proto) => query.sniffed_protocol == Some(*proto),
            CompiledMatcher::And(items) => items
                .iter()
                .all(|m| self.eval_matcher(m, query, domain, known_ips)),
            CompiledMatcher::Or(items) => items
                .iter()
                .any(|m| self.eval_matcher(m, query, domain, known_ips)),
            CompiledMatcher::Not(inner) => !self.eval_matcher(inner, query, domain, known_ips),
            CompiledMatcher::MatchAll => true,
        }
    }
}

fn compile_rule_list(rules: &[RuleConfig]) -> Result<Vec<CompiledRule>> {
    rules
        .iter()
        .map(|r| {
            Ok(CompiledRule {
                matcher: CompiledMatcher::compile(&r.matcher)?,
                desc: r.matcher.to_string(),
                action: r.action.clone(),
                no_resolve: r.no_resolve,
            })
        })
        .collect()
}
