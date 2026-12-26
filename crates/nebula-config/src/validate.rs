//! Strict semantic validation for [`NebulaConfig`].

use std::collections::{HashMap, HashSet};

use nebula_core::{NebulaError, Result};
use regex::Regex;

use crate::rule::{PortSpec, RuleAction, RuleConfig, RuleMatcher};
use crate::schema::{GroupKind, NebulaConfig};

/// Validation summary emitted on successful validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    /// Non-fatal advisory warnings.
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Visited,
}

fn is_builtin_outbound(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "direct" | "reject" | "reject-drop" | "reject_drop" | "compatible" | "pass" | "dns"
    )
}

impl NebulaConfig {
    /// Performs full semantic validation across tags, references, cycles, CIDRs, ports, and regexes.
    pub fn validate(&self) -> Result<ValidationReport> {
        let mut warnings = Vec::new();

        // 1. Duplicate tag checks.
        let mut inbound_tags = HashSet::new();
        for inbound in &self.inbounds {
            ensure_unique(&mut inbound_tags, &inbound.tag, "inbound")?;
        }

        let mut outbound_tags = HashSet::new();
        let mut group_tags = HashSet::new();
        let mut dialer_edges: HashMap<String, String> = HashMap::new();

        for outbound in &self.outbounds {
            ensure_unique(&mut outbound_tags, &outbound.tag, "outbound/group")?;
            if let Some(dp) = &outbound.common.dialer_proxy {
                dialer_edges.insert(outbound.tag.clone(), dp.clone());
            }
        }
        for group in &self.groups {
            ensure_unique(&mut outbound_tags, &group.tag, "outbound/group")?;
            group_tags.insert(group.tag.clone());
        }

        let mut dns_tags = HashSet::new();
        for upstream in &self.dns.upstreams {
            ensure_unique(&mut dns_tags, &upstream.tag, "dns upstream")?;
        }

        let mut proxy_provider_tags = HashSet::new();
        for provider in &self.providers.proxies {
            ensure_unique(&mut proxy_provider_tags, &provider.tag, "proxy provider")?;
        }

        let mut rule_provider_tags = HashSet::new();
        for provider in &self.providers.rules {
            ensure_unique(&mut rule_provider_tags, &provider.tag, "rule provider")?;
        }

        if self.kernel.max_connections > 1_000_000 {
            return Err(NebulaError::Validation(format!(
                "kernel.max_connections must be <= 1000000, got {}",
                self.kernel.max_connections
            )));
        }
        if self.logging.ring_buffer_size > 100_000 {
            return Err(NebulaError::Validation(format!(
                "logging.ring_buffer_size must be <= 100000, got {}",
                self.logging.ring_buffer_size
            )));
        }
        if self.dns.cache_size > 1_000_000 {
            return Err(NebulaError::Validation(format!(
                "dns.cache_size must be <= 1000000, got {}",
                self.dns.cache_size
            )));
        }
        if self.dns.fake_ip.pool_size > 1_000_000 {
            return Err(NebulaError::Validation(format!(
                "dns.fake_ip.pool_size must be <= 1000000, got {}",
                self.dns.fake_ip.pool_size
            )));
        }

        // 2. Fake-IP CIDR prefix checks.
        if self.dns.fake_ip.ipv4_cidr.prefix_len() > 28 {
            return Err(NebulaError::Validation(format!(
                "fake_ip.ipv4_cidr prefix length must be <= 28, got /{}",
                self.dns.fake_ip.ipv4_cidr.prefix_len()
            )));
        }
        if let Some(v6) = self.dns.fake_ip.ipv6_cidr
            && v6.prefix_len() > 120
        {
            return Err(NebulaError::Validation(format!(
                "fake_ip.ipv6_cidr prefix length must be <= 120, got /{}",
                v6.prefix_len()
            )));
        }

        // 3. DNS upstream references.
        for tag in &self.dns.default_upstreams {
            if !dns_tags.contains(tag) {
                return Err(NebulaError::Validation(format!(
                    "dns.default_upstreams references unknown upstream '{tag}'"
                )));
            }
        }
        for tag in &self.dns.fallback_upstreams {
            if !dns_tags.contains(tag) {
                return Err(NebulaError::Validation(format!(
                    "dns.fallback_upstreams references unknown upstream '{tag}'"
                )));
            }
        }
        for policy in &self.dns.policies {
            for tag in &policy.upstreams {
                if !dns_tags.contains(tag) {
                    return Err(NebulaError::Validation(format!(
                        "dns.policies references unknown upstream '{tag}'"
                    )));
                }
            }
        }
        for upstream in &self.dns.upstreams {
            if let Some(dp) = &upstream.dialer_proxy
                && !outbound_tags.contains(dp)
            {
                return Err(NebulaError::Validation(format!(
                    "dns upstream '{}' dialer_proxy references unknown target '{dp}'",
                    upstream.tag
                )));
            }
        }

        // 4. Default outbound reference.
        if let Some(def) = &self.kernel.default_outbound
            && !outbound_tags.contains(def)
            && !is_builtin_outbound(def)
        {
            return Err(NebulaError::Validation(format!(
                "kernel.default_outbound references unknown target '{def}'"
            )));
        }

        // 5. Dialer proxy references & cycle detection.
        for (src, dst) in &dialer_edges {
            if !outbound_tags.contains(dst) && !is_builtin_outbound(dst) {
                return Err(NebulaError::Validation(format!(
                    "outbound '{src}' dialer_proxy references unknown target '{dst}'"
                )));
            }
        }
        detect_single_edge_cycles(&dialer_edges, "dialer_proxy")?;

        // 6. Group member/provider/filter validation & cycle detection.
        let mut group_edges: HashMap<String, Vec<String>> = HashMap::new();
        for group in &self.groups {
            if let Some(pattern) = &group.filter_regex {
                Regex::new(pattern).map_err(|e| {
                    NebulaError::Validation(format!(
                        "group '{}' has invalid filter_regex '{pattern}': {e}",
                        group.tag
                    ))
                })?;
            }
            if let Some(pattern) = &group.exclude_filter {
                Regex::new(pattern).map_err(|e| {
                    NebulaError::Validation(format!(
                        "group '{}' has invalid exclude_filter '{pattern}': {e}",
                        group.tag
                    ))
                })?;
            }
            for provider in &group.providers {
                if !proxy_provider_tags.contains(provider) {
                    return Err(NebulaError::Validation(format!(
                        "group '{}' references unknown proxy provider '{provider}'",
                        group.tag
                    )));
                }
            }
            let mut edges = Vec::new();
            for member in &group.members {
                if !outbound_tags.contains(member) && !is_builtin_outbound(member) {
                    return Err(NebulaError::Validation(format!(
                        "group '{}' references unknown member '{member}'",
                        group.tag
                    )));
                }
                if group_tags.contains(member) {
                    edges.push(member.clone());
                }
            }
            if let GroupKind::Selector { default: Some(def) } = &group.kind
                && !group.members.contains(def)
            {
                return Err(NebulaError::Validation(format!(
                    "selector group '{}' default '{def}' is not listed in members",
                    group.tag
                )));
            }
            if group.members.is_empty() && group.providers.is_empty() {
                warnings.push(format!("group '{}' has no members or providers", group.tag));
            }
            group_edges.insert(group.tag.clone(), edges);
        }
        detect_cycles(&group_edges, "group")?;

        // 6b. Combined cycle detection across `outbound -> dialer_proxy` and `group -> members`.
        let mut combined_graph: HashMap<String, Vec<String>> = HashMap::new();
        for (src, dst) in &dialer_edges {
            combined_graph
                .entry(src.clone())
                .or_default()
                .push(dst.clone());
        }
        for group in &self.groups {
            let entry = combined_graph.entry(group.tag.clone()).or_default();
            for member in &group.members {
                entry.push(member.clone());
            }
        }
        detect_cycles(&combined_graph, "outbound/group")?;

        // 7. Rules and sub-rules validation & cycle detection.
        let mut sub_rule_edges: HashMap<String, Vec<String>> = HashMap::new();
        for rule in &self.rules {
            validate_rule(
                rule,
                &outbound_tags,
                &inbound_tags,
                &rule_provider_tags,
                &self.sub_rules,
                None,
                &mut warnings,
            )?;
        }
        for (name, chain) in &self.sub_rules {
            let mut edges = Vec::new();
            for rule in chain {
                validate_rule(
                    rule,
                    &outbound_tags,
                    &inbound_tags,
                    &rule_provider_tags,
                    &self.sub_rules,
                    Some(&mut edges),
                    &mut warnings,
                )?;
            }
            sub_rule_edges.insert(name.clone(), edges);
        }
        detect_cycles(&sub_rule_edges, "sub_rule")?;

        Ok(ValidationReport { warnings })
    }
}

fn ensure_unique(set: &mut HashSet<String>, tag: &str, kind: &str) -> Result<()> {
    if tag.trim().is_empty() {
        return Err(NebulaError::Validation(format!(
            "{kind} tag must not be empty"
        )));
    }
    if !set.insert(tag.to_string()) {
        return Err(NebulaError::Validation(format!(
            "duplicate {kind} tag '{tag}'"
        )));
    }
    Ok(())
}

fn validate_rule(
    rule: &RuleConfig,
    outbound_tags: &HashSet<String>,
    inbound_tags: &HashSet<String>,
    rule_provider_tags: &HashSet<String>,
    sub_rules: &HashMap<String, Vec<RuleConfig>>,
    sub_edges: Option<&mut Vec<String>>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    validate_matcher(&rule.matcher, inbound_tags, rule_provider_tags, warnings)?;
    match &rule.action {
        RuleAction::Outbound(tag) => {
            if !outbound_tags.contains(tag) && !is_builtin_outbound(tag) {
                return Err(NebulaError::Validation(format!(
                    "rule references unknown outbound/group '{tag}'"
                )));
            }
        }
        RuleAction::SubRule(name) => {
            if !sub_rules.contains_key(name) {
                return Err(NebulaError::Validation(format!(
                    "rule references unknown sub_rule '{name}'"
                )));
            }
            if let Some(edges) = sub_edges {
                edges.push(name.clone());
            }
        }
        RuleAction::Direct
        | RuleAction::Reject
        | RuleAction::RejectDrop
        | RuleAction::Pass
        | RuleAction::Dns => {}
    }
    Ok(())
}

fn validate_port_spec(spec: &PortSpec) -> Result<()> {
    match spec {
        PortSpec::Single(_) => Ok(()),
        PortSpec::Range { start, end } => {
            if start > end {
                Err(NebulaError::Validation(format!(
                    "invalid port range {start}-{end}: start > end"
                )))
            } else {
                Ok(())
            }
        }
        PortSpec::List(items) => {
            for item in items {
                validate_port_spec(item)?;
            }
            Ok(())
        }
    }
}

const MAX_MATCHER_DEPTH: usize = 32;
const MAX_CYCLE_DEPTH: usize = 128;

fn validate_matcher(
    matcher: &RuleMatcher,
    inbound_tags: &HashSet<String>,
    rule_provider_tags: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    validate_matcher_depth(matcher, inbound_tags, rule_provider_tags, warnings, 0)
}

fn validate_matcher_depth(
    matcher: &RuleMatcher,
    inbound_tags: &HashSet<String>,
    rule_provider_tags: &HashSet<String>,
    warnings: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_MATCHER_DEPTH {
        return Err(NebulaError::Validation(format!(
            "rule matcher nesting exceeds max depth {MAX_MATCHER_DEPTH}"
        )));
    }
    match matcher {
        RuleMatcher::DomainRegex(pattern) => {
            Regex::new(pattern).map_err(|e| {
                NebulaError::Validation(format!("invalid domain_regex '{pattern}': {e}"))
            })?;
        }
        RuleMatcher::ProcessNameRegex(pattern) => {
            Regex::new(pattern).map_err(|e| {
                NebulaError::Validation(format!("invalid process_name_regex '{pattern}': {e}"))
            })?;
        }
        RuleMatcher::ProcessPathRegex(pattern) => {
            Regex::new(pattern).map_err(|e| {
                NebulaError::Validation(format!("invalid process_path_regex '{pattern}': {e}"))
            })?;
        }
        RuleMatcher::Port(spec) | RuleMatcher::SrcPort(spec) | RuleMatcher::InPort(spec) => {
            validate_port_spec(spec)?;
        }
        RuleMatcher::Inbound(tag) => {
            if !inbound_tags.is_empty() && !inbound_tags.contains(tag) {
                return Err(NebulaError::Validation(format!(
                    "rule references unknown inbound '{tag}'"
                )));
            }
        }
        RuleMatcher::RuleSet(tag) => {
            if !rule_provider_tags.contains(tag) {
                return Err(NebulaError::Validation(format!(
                    "rule references unknown rule_set '{tag}'"
                )));
            }
        }
        RuleMatcher::And(items) | RuleMatcher::Or(items) => {
            if items.is_empty() {
                return Err(NebulaError::Validation(
                    "composite rule matcher must not be empty".into(),
                ));
            }
            for item in items {
                validate_matcher_depth(item, inbound_tags, rule_provider_tags, warnings, depth + 1)?;
            }
        }
        RuleMatcher::Not(inner) => {
            validate_matcher_depth(inner, inbound_tags, rule_provider_tags, warnings, depth + 1)?;
        }
        RuleMatcher::Unsupported(raw) => {
            warnings.push(format!("unsupported Mihomo rule (will never match): {raw}"));
        }
        RuleMatcher::Domain(_)
        | RuleMatcher::DomainSuffix(_)
        | RuleMatcher::DomainKeyword(_)
        | RuleMatcher::DomainWildcard(_)
        | RuleMatcher::IpCidr(_)
        | RuleMatcher::SrcIpCidr(_)
        | RuleMatcher::IpSuffix(_)
        | RuleMatcher::SrcIpSuffix(_)
        | RuleMatcher::GeoIp(_)
        | RuleMatcher::SrcGeoIp(_)
        | RuleMatcher::GeoSite(_)
        | RuleMatcher::Network(_)
        | RuleMatcher::InType(_)
        | RuleMatcher::InUser(_)
        | RuleMatcher::ProcessName(_)
        | RuleMatcher::ProcessPath(_)
        | RuleMatcher::Uid(_)
        | RuleMatcher::SniffedProtocol(_)
        | RuleMatcher::MatchAll => {}
    }
    Ok(())
}

fn detect_single_edge_cycles(edges: &HashMap<String, String>, kind: &str) -> Result<()> {
    let graph: HashMap<String, Vec<String>> = edges
        .iter()
        .map(|(k, v)| (k.clone(), vec![v.clone()]))
        .collect();
    detect_cycles(&graph, kind)
}

fn detect_cycles(graph: &HashMap<String, Vec<String>>, kind: &str) -> Result<()> {
    let mut state: HashMap<&str, VisitState> = HashMap::new();
    let mut stack: Vec<&str> = Vec::new();

    for node in graph.keys() {
        if !state.contains_key(node.as_str()) {
            dfs_cycle(node.as_str(), graph, &mut state, &mut stack, kind)?;
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(
    node: &'a str,
    graph: &'a HashMap<String, Vec<String>>,
    state: &mut HashMap<&'a str, VisitState>,
    stack: &mut Vec<&'a str>,
    kind: &str,
) -> Result<()> {
    if stack.len() >= MAX_CYCLE_DEPTH {
        return Err(NebulaError::Validation(format!(
            "{kind} nesting exceeds max depth {MAX_CYCLE_DEPTH}"
        )));
    }
    state.insert(node, VisitState::Visiting);
    stack.push(node);

    if let Some(neighbors) = graph.get(node) {
        for next in neighbors {
            match state.get(next.as_str()).copied() {
                Some(VisitState::Visiting) => {
                    let start = stack.iter().position(|n| *n == next.as_str()).unwrap_or(0);
                    let mut cycle = stack[start..].join(" -> ");
                    cycle.push_str(" -> ");
                    cycle.push_str(next);
                    return Err(NebulaError::Validation(format!(
                        "{kind} cycle detected: {cycle}"
                    )));
                }
                Some(VisitState::Visited) => {}
                None => dfs_cycle(next.as_str(), graph, state, stack, kind)?,
            }
        }
    }

    stack.pop();
    state.insert(node, VisitState::Visited);
    Ok(())
}
