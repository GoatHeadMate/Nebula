//! Immutable compiled routing engine with lazy DNS resolution, sub-rules, and `explain()`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use nebula_config::{
    FindProcessMode, KernelMode, NebulaConfig, PortSpec, RuleAction, RuleConfig, RuleMatcher,
};
use nebula_core::{
    DnsResolver, NebulaError, Network, ResolveStrategy, Result, SessionMetadata, SharedStr,
    SniffProtocol, TargetAddr, normalize_domain,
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
    pub matched_rule_desc: SharedStr,
    /// Clash/Mihomo rule type (e.g. `DOMAIN-SUFFIX`, `IP-CIDR`, `MATCH`).
    #[serde(default)]
    pub rule_type: SharedStr,
    /// Clash/Mihomo rule payload (e.g. `google.com`).
    #[serde(default)]
    pub rule_payload: SharedStr,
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
            inbound: Some(meta.inbound_tag.to_string()),
            process_name: meta.process.as_ref().and_then(|p| p.name.clone()),
            process_path: meta.process.as_ref().and_then(|p| p.path.clone()),
            uid: meta.process.as_ref().and_then(|p| p.uid),
            sniffed_protocol: meta.sniff.as_ref().map(|s| s.protocol),
        }
    }
}

struct EvalInput<'a> {
    domain: Option<&'a str>,
    ip: Option<IpAddr>,
    port: u16,
    network: Network,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    inbound: Option<&'a str>,
    inbound_type: Option<&'a str>,
    inbound_port: Option<u16>,
    inbound_user: Option<&'a str>,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    uid: Option<u32>,
    sniffed_protocol: Option<SniffProtocol>,
}

fn normalize_domain_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_end_matches('.');
    if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(trimmed.to_ascii_lowercase())
    }
}

enum CompiledMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    DomainWildcard(Regex),
    IpCidr(ipnet::IpNet),
    SrcIpCidr(ipnet::IpNet),
    IpSuffix(ipnet::IpNet),
    SrcIpSuffix(ipnet::IpNet),
    GeoIp(String),
    SrcGeoIp(String),
    GeoSite(String),
    RuleSet(String),
    Port(PortSpec),
    SrcPort(PortSpec),
    Network(Network),
    Inbound(String),
    InType(String),
    InPort(PortSpec),
    InUser(String),
    ProcessName(String),
    ProcessNameRegex(Regex),
    ProcessPath(String),
    ProcessPathRegex(Regex),
    Uid(u32),
    SniffedProtocol(SniffProtocol),
    And(Vec<CompiledMatcher>),
    Or(Vec<CompiledMatcher>),
    Not(Box<CompiledMatcher>),
    Unsupported,
    MatchAll,
}

fn compile_wildcard_regex(pattern: &str) -> Result<Regex> {
    let mut re = String::with_capacity(pattern.len() + 8);
    re.push('^');
    for ch in pattern.trim().to_ascii_lowercase().chars() {
        match ch {
            '*' => re.push_str("[^.]*"),
            '?' => re.push('.'),
            '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                re.push('\\');
                re.push(ch);
            }
            c => re.push(c),
        }
    }
    re.push('$');
    Regex::new(&re)
        .map_err(|e| NebulaError::Route(format!("invalid domain_wildcard '{pattern}': {e}")))
}

fn ip_suffix_matches(net: &ipnet::IpNet, ip: IpAddr) -> bool {
    match (net, ip) {
        (ipnet::IpNet::V4(n), IpAddr::V4(addr)) => {
            let bits = n.prefix_len();
            if bits == 0 {
                return true;
            }
            if bits >= 32 {
                return n.addr() == addr;
            }
            let mask = (1u32 << bits) - 1;
            (u32::from(n.addr()) & mask) == (u32::from(addr) & mask)
        }
        (ipnet::IpNet::V6(n), IpAddr::V6(addr)) => {
            let bits = n.prefix_len();
            if bits == 0 {
                return true;
            }
            if bits >= 128 {
                return n.addr() == addr;
            }
            let mask = (1u128 << bits) - 1;
            (u128::from(n.addr()) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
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
            RuleMatcher::DomainWildcard(p) => Self::DomainWildcard(compile_wildcard_regex(p)?),
            RuleMatcher::IpCidr(c) => Self::IpCidr(*c),
            RuleMatcher::SrcIpCidr(c) => Self::SrcIpCidr(*c),
            RuleMatcher::IpSuffix(c) => Self::IpSuffix(*c),
            RuleMatcher::SrcIpSuffix(c) => Self::SrcIpSuffix(*c),
            RuleMatcher::GeoIp(code) => Self::GeoIp(code.trim().to_ascii_uppercase()),
            RuleMatcher::SrcGeoIp(code) => Self::SrcGeoIp(code.trim().to_ascii_uppercase()),
            RuleMatcher::GeoSite(cat) => Self::GeoSite(cat.trim().to_ascii_lowercase()),
            RuleMatcher::RuleSet(tag) => Self::RuleSet(tag.clone()),
            RuleMatcher::Port(spec) => Self::Port(spec.clone()),
            RuleMatcher::SrcPort(spec) => Self::SrcPort(spec.clone()),
            RuleMatcher::Network(net) => Self::Network(*net),
            RuleMatcher::Inbound(tag) => Self::Inbound(tag.clone()),
            RuleMatcher::InType(t) => Self::InType(t.trim().to_ascii_lowercase()),
            RuleMatcher::InPort(spec) => Self::InPort(spec.clone()),
            RuleMatcher::InUser(u) => Self::InUser(u.clone()),
            RuleMatcher::ProcessName(name) => Self::ProcessName(name.to_ascii_lowercase()),
            RuleMatcher::ProcessNameRegex(p) => Self::ProcessNameRegex(
                Regex::new(p).map_err(|e| {
                    NebulaError::Route(format!("invalid process_name_regex '{p}': {e}"))
                })?,
            ),
            RuleMatcher::ProcessPath(path) => Self::ProcessPath(path.to_ascii_lowercase()),
            RuleMatcher::ProcessPathRegex(p) => Self::ProcessPathRegex(
                Regex::new(p).map_err(|e| {
                    NebulaError::Route(format!("invalid process_path_regex '{p}': {e}"))
                })?,
            ),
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
            RuleMatcher::Unsupported(_) => Self::Unsupported,
            RuleMatcher::MatchAll => Self::MatchAll,
        })
    }

    fn needs_process(&self) -> bool {
        match self {
            Self::ProcessName(_)
            | Self::ProcessNameRegex(_)
            | Self::ProcessPath(_)
            | Self::ProcessPathRegex(_)
            | Self::Uid(_) => true,
            Self::And(items) | Self::Or(items) => items.iter().any(Self::needs_process),
            Self::Not(inner) => inner.needs_process(),
            _ => false,
        }
    }

    fn needs_sniff(&self) -> bool {
        match self {
            Self::SniffedProtocol(_) => true,
            Self::And(items) | Self::Or(items) => items.iter().any(Self::needs_sniff),
            Self::Not(inner) => inner.needs_sniff(),
            _ => false,
        }
    }

    fn needs_ip(&self, rule_sets: &HashMap<String, Arc<CompiledRuleSet>>) -> bool {
        match self {
            Self::IpCidr(_) | Self::IpSuffix(_) | Self::GeoIp(_) => true,
            Self::RuleSet(tag) => rule_sets.get(tag).is_some_and(|s| s.has_ips),
            Self::And(items) | Self::Or(items) => items.iter().any(|m| m.needs_ip(rule_sets)),
            Self::Not(inner) => inner.needs_ip(rule_sets),
            _ => false,
        }
    }
}

// Only index contiguous runs of pure domain rules. Crossing an IP, process,
// or logical rule could skip a higher-priority action or a lazy DNS lookup.
#[derive(Default)]
struct DomainRun {
    end: usize,
    exact: HashMap<String, usize>,
    suffix: HashMap<String, usize>,
}

impl DomainRun {
    fn first_match(&self, domain: &str) -> usize {
        let mut first = self.exact.get(domain).copied().unwrap_or(self.end);
        let mut rest = domain;
        loop {
            if let Some(&idx) = self.suffix.get(rest) {
                first = first.min(idx);
            }
            let Some((_, next)) = rest.split_once('.') else {
                break;
            };
            rest = next;
        }
        first
    }
}

struct CompiledRule {
    domain_run: Option<Box<DomainRun>>,
    matcher: CompiledMatcher,
    desc: SharedStr,
    rule_type: SharedStr,
    rule_payload: SharedStr,
    action: RuleAction,
    no_resolve: bool,
    needs_ip: bool,
}

/// Compiled routing table supporting lazy DNS, GeoIP/GeoSite, rule-sets, sub-rules, and tracing.
pub struct CompiledRouter {
    mode: AtomicU8,
    needs_process: bool,
    needs_sniff: bool,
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
        let main_rules = compile_rule_list(&config.rules, &rule_sets)?;
        let mut sub_rules = HashMap::new();
        for (name, list) in &config.sub_rules {
            sub_rules.insert(name.clone(), compile_rule_list(list, &rule_sets)?);
        }
        let default_outbound = config
            .kernel
            .default_outbound
            .clone()
            .unwrap_or_else(|| "direct".into());

        Ok(Self {
            needs_process: main_rules
                .iter()
                .chain(sub_rules.values().flatten())
                .any(|rule| rule.matcher.needs_process()),
            needs_sniff: main_rules
                .iter()
                .chain(sub_rules.values().flatten())
                .any(|rule| rule.matcher.needs_sniff()),
            mode: AtomicU8::new(encode_mode(config.kernel.mode)),
            default_outbound,
            main_rules,
            sub_rules,
            rule_sets,
            geoip,
            geosite,
        })
    }

    /// Skip expensive OS process scans in strict mode when no rule needs them.
    pub fn needs_process(&self, mode: FindProcessMode) -> bool {
        match mode {
            FindProcessMode::Off => false,
            FindProcessMode::Always => true,
            FindProcessMode::Strict => self.needs_process && self.mode() == KernelMode::Rule,
        }
    }

    /// Returns `true` if any compiled rule inspects `sniffed_protocol`.
    pub fn needs_sniff(&self) -> bool {
        self.needs_sniff && self.mode() == KernelMode::Rule
    }

    /// Returns the active routing mode (`rule`, `global`, or `direct`).
    pub fn mode(&self) -> KernelMode {
        decode_mode(self.mode.load(Ordering::Relaxed))
    }

    /// Atomically updates the active routing mode without rebuilding the routing table.
    pub fn set_mode(&self, mode: KernelMode) {
        self.mode.store(encode_mode(mode), Ordering::Relaxed);
    }

    /// Evaluates an active [`SessionMetadata`] returning the routing decision without cloning metadata.
    pub async fn match_session(
        &self,
        meta: &SessionMetadata,
        resolver: Option<&dyn DnsResolver>,
    ) -> Result<RouteDecision> {
        let input = EvalInput {
            domain: meta.effective_domain(),
            ip: meta.effective_ip(),
            port: meta.dst.port,
            network: meta.network,
            src_ip: Some(meta.src_addr.ip()),
            src_port: Some(meta.src_addr.port()),
            inbound: Some(meta.inbound_tag.as_str()),
            inbound_type: Some(meta.inbound_type.as_ref()),
            inbound_port: (meta.inbound_port > 0).then_some(meta.inbound_port),
            inbound_user: meta.inbound_user.as_deref(),
            process_name: meta.process.as_ref().and_then(|p| p.name.as_deref()),
            process_path: meta.process.as_ref().and_then(|p| p.path.as_deref()),
            uid: meta.process.as_ref().and_then(|p| p.uid),
            sniffed_protocol: meta.sniff.as_ref().map(|s| s.protocol),
        };
        self.evaluate(&input, resolver, false).await
    }

    /// Evaluates a dry-run [`ExplainQuery`] and returns a step-by-step evaluation trace.
    pub async fn explain(
        &self,
        query: &ExplainQuery,
        resolver: Option<&dyn DnsResolver>,
    ) -> Result<RouteDecision> {
        let input = EvalInput {
            domain: query.host.as_domain(),
            ip: query.host.as_ip(),
            port: query.host.port,
            network: query.network,
            src_ip: query.src_ip,
            src_port: query.src_port,
            inbound: query.inbound.as_deref(),
            inbound_type: None,
            inbound_port: None,
            inbound_user: None,
            process_name: query.process_name.as_deref(),
            process_path: query.process_path.as_deref(),
            uid: query.uid,
            sniffed_protocol: query.sniffed_protocol,
        };
        self.evaluate(&input, resolver, true).await
    }

    async fn evaluate(
        &self,
        query: &EvalInput<'_>,
        resolver: Option<&dyn DnsResolver>,
        record_trace: bool,
    ) -> Result<RouteDecision> {
        match self.mode() {
            KernelMode::Direct => {
                return Ok(RouteDecision {
                    action: RuleAction::Direct,
                    matched_rule_index: None,
                    matched_rule_desc: "mode:direct".into(),
                    rule_type: "MATCH".into(),
                    rule_payload: "direct".into(),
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
                    rule_type: "MATCH".into(),
                    rule_payload: "global".into(),
                    sub_rule_chain: Vec::new(),
                    resolved_ips: Vec::new(),
                    trace: Vec::new(),
                });
            }
            KernelMode::Rule => {}
        }

        let domain = query.domain.map(normalize_domain_cow);
        let inline_ip = query.ip;
        let mut resolved_ips: Vec<IpAddr> = Vec::new();
        let mut dns_attempted = false;
        let mut sub_rule_chain = Vec::new();
        let mut visited_sub_rules: Vec<&str> = Vec::new();
        let mut trace = Vec::new();

        let mut current_chain_name = "main";
        let mut current_rules = &self.main_rules;

        for _depth in 0..MAX_SUB_RULE_DEPTH {
            let mut jumped = false;

            let mut cursor = 0;
            while let Some(rule) = current_rules.get(cursor) {
                // Keep explain() linear so its trace includes every skipped rule.
                // Bound repeated suffix hashing for oversized, non-DNS host strings.
                if !record_trace
                    && let Some(run) = &rule.domain_run
                    && domain.as_ref().is_none_or(|d| d.len() <= 253)
                {
                    let idx = domain.as_deref().map_or(run.end, |d| run.first_match(d));
                    if idx == run.end {
                        cursor = run.end;
                        continue;
                    }
                    cursor = idx;
                }
                let idx = cursor;
                let rule = &current_rules[idx];
                cursor += 1;

                // Evaluate matcher synchronously when no DNS lookup can happen (avoids Box::pin).
                let mut note = None;
                let matched = if !rule.needs_ip
                    || inline_ip.is_some()
                    || !resolved_ips.is_empty()
                    || rule.no_resolve
                {
                    if record_trace && rule.needs_ip && rule.no_resolve && inline_ip.is_none() {
                        note = Some("skipped DNS (no_resolve)".into());
                    }
                    let known_ips: &[IpAddr] = if !resolved_ips.is_empty() {
                        &resolved_ips
                    } else {
                        inline_ip.as_slice()
                    };
                    self.eval_matcher(&rule.matcher, query, domain.as_deref(), known_ips)
                } else {
                    self.eval_matcher_lazy(
                        &rule.matcher,
                        query,
                        domain.as_deref(),
                        inline_ip,
                        &mut resolved_ips,
                        &mut dns_attempted,
                        rule.no_resolve,
                        resolver,
                        record_trace.then_some(&mut note),
                    )
                    .await
                };

                if record_trace {
                    trace.push(ExplainStep {
                        chain: current_chain_name.to_owned(),
                        index: idx,
                        rule: rule.desc.to_string(),
                        matched,
                        action: matched.then(|| rule.action.to_string()),
                        note,
                    });
                }

                if matched {
                    match &rule.action {
                        RuleAction::Pass => {
                            // Mihomo PASS: match is recorded in trace, continue scanning subsequent rules.
                            continue;
                        }
                        RuleAction::SubRule(next_name) => {
                            if visited_sub_rules.contains(&next_name.as_str()) {
                                return Err(NebulaError::Route(format!(
                                    "sub_rule cycle detected at '{next_name}'"
                                )));
                            }
                            let next_rules = self.sub_rules.get(next_name).ok_or_else(|| {
                                NebulaError::Route(format!("unknown sub_rule '{next_name}'"))
                            })?;
                            visited_sub_rules.push(next_name.as_str());
                            sub_rule_chain.push(next_name.clone());
                            current_chain_name = next_name;
                            current_rules = next_rules;
                            jumped = true;
                            break;
                        }
                        _ => {
                            return Ok(RouteDecision {
                                action: rule.action.clone(),
                                matched_rule_index: Some(idx),
                                matched_rule_desc: rule.desc.clone(),
                                rule_type: rule.rule_type.clone(),
                                rule_payload: rule.rule_payload.clone(),
                                sub_rule_chain,
                                resolved_ips,
                                trace,
                            });
                        }
                    }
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
            rule_type: "MATCH".into(),
            rule_payload: "".into(),
            sub_rule_chain,
            resolved_ips,
            trace,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn eval_matcher_lazy(
        &self,
        matcher: &CompiledMatcher,
        query: &EvalInput<'_>,
        domain: Option<&str>,
        inline_ip: Option<IpAddr>,
        resolved_ips: &mut Vec<IpAddr>,
        dns_attempted: &mut bool,
        no_resolve: bool,
        resolver: Option<&dyn DnsResolver>,
        mut note: Option<&mut Option<String>>,
    ) -> bool {
        match matcher {
            CompiledMatcher::And(items) => {
                for m in items {
                    let sub_note = note.as_deref_mut();
                    if !Box::pin(self.eval_matcher_lazy(
                        m,
                        query,
                        domain,
                        inline_ip,
                        resolved_ips,
                        dns_attempted,
                        no_resolve,
                        resolver,
                        sub_note,
                    ))
                    .await
                    {
                        return false;
                    }
                }
                true
            }
            CompiledMatcher::Or(items) => {
                for m in items {
                    let sub_note = note.as_deref_mut();
                    if Box::pin(self.eval_matcher_lazy(
                        m,
                        query,
                        domain,
                        inline_ip,
                        resolved_ips,
                        dns_attempted,
                        no_resolve,
                        resolver,
                        sub_note,
                    ))
                    .await
                    {
                        return true;
                    }
                }
                false
            }
            CompiledMatcher::Not(inner) => {
                !Box::pin(self.eval_matcher_lazy(
                    inner,
                    query,
                    domain,
                    inline_ip,
                    resolved_ips,
                    dns_attempted,
                    no_resolve,
                    resolver,
                    note,
                ))
                .await
            }
            other => {
                if other.needs_ip(&self.rule_sets)
                    && inline_ip.is_none()
                    && resolved_ips.is_empty()
                {
                    if no_resolve {
                        if let Some(n) = note {
                            *n = Some("skipped DNS (no_resolve)".into());
                        }
                    } else if !*dns_attempted
                        && let Some(dom) = domain
                        && let Some(dns) = resolver
                    {
                        *dns_attempted = true;
                        match dns.resolve_ips(dom, ResolveStrategy::PreferIpv4).await {
                            Ok(ips) => {
                                if let Some(n) = note {
                                    *n = Some(format!("lazy resolved {dom} -> {ips:?}"));
                                }
                                *resolved_ips = ips;
                            }
                            Err(e) => {
                                if let Some(n) = note {
                                    *n = Some(format!("lazy DNS failed for {dom}: {e}"));
                                }
                            }
                        }
                    }
                }
                let known_ips: &[IpAddr] = if !resolved_ips.is_empty() {
                    resolved_ips
                } else {
                    inline_ip.as_slice()
                };
                self.eval_matcher(other, query, domain, known_ips)
            }
        }
    }

    fn eval_matcher(
        &self,
        matcher: &CompiledMatcher,
        query: &EvalInput<'_>,
        domain: Option<&str>,
        known_ips: &[IpAddr],
    ) -> bool {
        match matcher {
            CompiledMatcher::Domain(expected) => domain.is_some_and(|d| d == expected),
            CompiledMatcher::DomainSuffix(suffix) => domain.is_some_and(|d| {
                d == suffix
                    || d.strip_suffix(suffix.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }),
            CompiledMatcher::DomainKeyword(kw) => domain.is_some_and(|d| d.contains(kw)),
            CompiledMatcher::DomainRegex(re) | CompiledMatcher::DomainWildcard(re) => {
                domain.is_some_and(|d| re.is_match(d))
            }
            CompiledMatcher::IpCidr(cidr) => known_ips.iter().any(|ip| cidr.contains(ip)),
            CompiledMatcher::SrcIpCidr(cidr) => query.src_ip.is_some_and(|ip| cidr.contains(&ip)),
            CompiledMatcher::IpSuffix(cidr) => {
                known_ips.iter().any(|ip| ip_suffix_matches(cidr, *ip))
            }
            CompiledMatcher::SrcIpSuffix(cidr) => query
                .src_ip
                .is_some_and(|ip| ip_suffix_matches(cidr, ip)),
            CompiledMatcher::GeoIp(code) => {
                if matches!(code.as_str(), "LAN" | "PRIVATE") {
                    return known_ips.iter().any(|ip| is_lan_ip(*ip));
                }
                if let Some(db) = &self.geoip {
                    known_ips.iter().any(|ip| db.matches_country(*ip, code))
                } else {
                    false
                }
            }
            CompiledMatcher::SrcGeoIp(code) => {
                let Some(src) = query.src_ip else {
                    return false;
                };
                if matches!(code.as_str(), "LAN" | "PRIVATE") {
                    return is_lan_ip(src);
                }
                self.geoip
                    .as_ref()
                    .is_some_and(|db| db.matches_country(src, code))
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
            CompiledMatcher::Port(spec) => spec.matches(query.port),
            CompiledMatcher::SrcPort(spec) => query.src_port.is_some_and(|p| spec.matches(p)),
            CompiledMatcher::Network(net) => query.network == *net,
            CompiledMatcher::Inbound(tag) => query.inbound == Some(tag.as_str()),
            CompiledMatcher::InType(t) => query
                .inbound_type
                .is_some_and(|it| it.eq_ignore_ascii_case(t)),
            CompiledMatcher::InPort(spec) => query.inbound_port.is_some_and(|p| spec.matches(p)),
            CompiledMatcher::InUser(u) => query.inbound_user == Some(u.as_str()),
            CompiledMatcher::ProcessName(expected) => query
                .process_name
                .is_some_and(|p| p.eq_ignore_ascii_case(expected)),
            CompiledMatcher::ProcessNameRegex(re) => {
                query.process_name.is_some_and(|p| re.is_match(p))
            }
            CompiledMatcher::ProcessPath(expected) => query
                .process_path
                .is_some_and(|p| contains_ignore_ascii_case(p, expected)),
            CompiledMatcher::ProcessPathRegex(re) => {
                query.process_path.is_some_and(|p| re.is_match(p))
            }
            CompiledMatcher::Uid(uid) => query.uid == Some(*uid),
            CompiledMatcher::SniffedProtocol(proto) => query.sniffed_protocol == Some(*proto),
            CompiledMatcher::And(items) => items
                .iter()
                .all(|m| self.eval_matcher(m, query, domain, known_ips)),
            CompiledMatcher::Or(items) => items
                .iter()
                .any(|m| self.eval_matcher(m, query, domain, known_ips)),
            CompiledMatcher::Not(inner) => !self.eval_matcher(inner, query, domain, known_ips),
            CompiledMatcher::Unsupported => false,
            CompiledMatcher::MatchAll => true,
        }
    }
}

fn contains_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    hb.windows(nb.len())
        .any(|w| w.eq_ignore_ascii_case(nb))
}

fn compile_rule_list(
    rules: &[RuleConfig],
    rule_sets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Result<Vec<CompiledRule>> {
    let mut compiled = Vec::with_capacity(rules.len());
    for r in rules {
        let matcher = CompiledMatcher::compile(&r.matcher)?;
        let needs_ip = matcher.needs_ip(rule_sets);
        let (rule_type, rule_payload) = r.matcher.clash_type_and_payload();
        compiled.push(CompiledRule {
            matcher,
            desc: SharedStr::from(r.matcher.to_string()),
            rule_type: SharedStr::from(rule_type),
            rule_payload: SharedStr::from(rule_payload),
            action: r.action.clone(),
            no_resolve: r.no_resolve,
            needs_ip,
            domain_run: None,
        });
    }

    // Short runs are cheaper to scan. Leave the first rule on the linear
    // path so a frequent first hit needs no hashing even in a long chain.
    let mut start = 0;
    while start < compiled.len() {
        let mut end = start;
        while end < compiled.len()
            && matches!(
                compiled[end].matcher,
                CompiledMatcher::Domain(_) | CompiledMatcher::DomainSuffix(_)
            )
        {
            end += 1;
        }
        if end - start >= 16 {
            let mut run = DomainRun {
                end,
                ..Default::default()
            };
            for (idx, rule) in compiled.iter().enumerate().take(end).skip(start + 1) {
                match &rule.matcher {
                    CompiledMatcher::Domain(s) => {
                        run.exact.entry(s.clone()).or_insert(idx);
                    }
                    CompiledMatcher::DomainSuffix(s) => {
                        run.suffix.entry(s.clone()).or_insert(idx);
                    }
                    _ => unreachable!(),
                }
            }
            compiled[start + 1].domain_run = Some(Box::new(run));
        }
        start = end + 1;
    }
    Ok(compiled)
}
