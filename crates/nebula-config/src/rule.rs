//! Routing rule AST, port specifications, and compact shorthand rule parser.

use std::fmt;
use std::str::FromStr;

use ipnet::IpNet;
use nebula_core::{NebulaError, Network, Result, SniffProtocol};
use serde::{Deserialize, Deserializer, Serialize, de};

/// Single port or inclusive port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortSpec {
    /// Exact port match.
    Single(u16),
    /// Inclusive port range `[start, end]`.
    Range {
        /// Inclusive start port.
        start: u16,
        /// Inclusive end port.
        end: u16,
    },
}

impl PortSpec {
    /// Returns `true` if `port` matches this specification.
    pub fn matches(&self, port: u16) -> bool {
        match *self {
            Self::Single(p) => port == p,
            Self::Range { start, end } => port >= start && port <= end,
        }
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single(p) => write!(f, "{p}"),
            Self::Range { start, end } => write!(f, "{start}-{end}"),
        }
    }
}

impl FromStr for PortSpec {
    type Err = NebulaError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| NebulaError::Config(format!("invalid port range start: {s}")))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| NebulaError::Config(format!("invalid port range end: {s}")))?;
            Ok(Self::Range { start, end })
        } else {
            let port: u16 = s
                .parse()
                .map_err(|_| NebulaError::Config(format!("invalid port: {s}")))?;
            Ok(Self::Single(port))
        }
    }
}

impl Serialize for PortSpec {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Single(p) => serializer.serialize_u16(*p),
            Self::Range { start, end } => serializer.serialize_str(&format!("{start}-{end}")),
        }
    }
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct PortSpecVisitor;
        impl<'de> de::Visitor<'de> for PortSpecVisitor {
            type Value = PortSpec;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a port number or range string like \"8000-9000\"")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                let port = u16::try_from(value).map_err(|_| E::custom("port out of u16 range"))?;
                Ok(PortSpec::Single(port))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
                let port = u16::try_from(value).map_err(|_| E::custom("port out of u16 range"))?;
                Ok(PortSpec::Single(port))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                PortSpec::from_str(value).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(PortSpecVisitor)
    }
}

/// Predicate evaluated by the Nebula routing engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RuleMatcher {
    /// Exact domain match.
    Domain(String),
    /// Domain suffix match.
    DomainSuffix(String),
    /// Substring keyword match against domain.
    DomainKeyword(String),
    /// Regular expression match against domain.
    DomainRegex(String),
    /// Destination IP CIDR match.
    IpCidr(IpNet),
    /// Source IP CIDR match.
    SrcIpCidr(IpNet),
    /// GeoIP country ISO code (e.g., `CN`, `US`).
    GeoIp(String),
    /// GeoSite category name.
    GeoSite(String),
    /// Named rule-set reference.
    RuleSet(String),
    /// Destination port or port range.
    Port(PortSpec),
    /// Source port or port range.
    SrcPort(PortSpec),
    /// Transport network (`tcp` or `udp`).
    Network(Network),
    /// Inbound listener tag.
    Inbound(String),
    /// Exact or case-insensitive local process name.
    ProcessName(String),
    /// Local process executable path prefix/exact match.
    ProcessPath(String),
    /// Local socket owner UID.
    Uid(u32),
    /// Protocol detected by sniffer (`tls`, `http`, `quic`).
    SniffedProtocol(SniffProtocol),
    /// Logical AND over child matchers.
    And(Vec<RuleMatcher>),
    /// Logical OR over child matchers.
    Or(Vec<RuleMatcher>),
    /// Logical negation of a child matcher.
    Not(Box<RuleMatcher>),
    /// Matches every session unconditionally.
    MatchAll,
}

impl fmt::Display for RuleMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(v) => write!(f, "domain:{v}"),
            Self::DomainSuffix(v) => write!(f, "domain_suffix:{v}"),
            Self::DomainKeyword(v) => write!(f, "domain_keyword:{v}"),
            Self::DomainRegex(v) => write!(f, "domain_regex:{v}"),
            Self::IpCidr(v) => write!(f, "ip_cidr:{v}"),
            Self::SrcIpCidr(v) => write!(f, "src_ip_cidr:{v}"),
            Self::GeoIp(v) => write!(f, "geoip:{v}"),
            Self::GeoSite(v) => write!(f, "geosite:{v}"),
            Self::RuleSet(v) => write!(f, "rule_set:{v}"),
            Self::Port(v) => write!(f, "port:{v}"),
            Self::SrcPort(v) => write!(f, "src_port:{v}"),
            Self::Network(v) => write!(f, "network:{v}"),
            Self::Inbound(v) => write!(f, "inbound:{v}"),
            Self::ProcessName(v) => write!(f, "process_name:{v}"),
            Self::ProcessPath(v) => write!(f, "process_path:{v}"),
            Self::Uid(v) => write!(f, "uid:{v}"),
            Self::SniffedProtocol(v) => write!(f, "sniffed_protocol:{v}"),
            Self::And(items) => {
                write!(f, "and(")?;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{item}")?;
                }
                write!(f, ")")
            }
            Self::Or(items) => {
                write!(f, "or(")?;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{item}")?;
                }
                write!(f, ")")
            }
            Self::Not(inner) => write!(f, "not({inner})"),
            Self::MatchAll => write!(f, "match_all"),
        }
    }
}

/// Action taken when a routing rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "target", rename_all = "snake_case")]
pub enum RuleAction {
    /// Route to a named outbound or proxy group.
    Outbound(String),
    /// Connect directly bypassing proxies.
    Direct,
    /// Reject/drop the session.
    Reject,
    /// Silently drop the session/packets without sending reset/ICMP errors.
    RejectDrop,
    /// Hijack to the built-in DNS engine.
    Dns,
    /// Jump into a named sub-rule chain.
    SubRule(String),
}

impl fmt::Display for RuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Outbound(tag) => write!(f, "{tag}"),
            Self::Direct => write!(f, "direct"),
            Self::Reject => write!(f, "reject"),
            Self::RejectDrop => write!(f, "reject_drop"),
            Self::Dns => write!(f, "dns"),
            Self::SubRule(name) => write!(f, "sub_rule:{name}"),
        }
    }
}

/// Configured routing rule (deserializable from either structured table or shorthand string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleConfig {
    /// Matching predicate.
    pub matcher: RuleMatcher,
    /// Action taken upon match.
    pub action: RuleAction,
    /// Skip DNS resolution when evaluating IP-dependent matchers.
    #[serde(default)]
    pub no_resolve: bool,
    /// Optional human-readable comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl<'de> Deserialize<'de> for RuleConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct StructuredRule {
            matcher: RuleMatcher,
            action: RuleAction,
            #[serde(default)]
            no_resolve: bool,
            #[serde(default)]
            comment: Option<String>,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RuleRepr {
            Shorthand(String),
            Structured(StructuredRule),
        }

        match RuleRepr::deserialize(deserializer)? {
            RuleRepr::Shorthand(s) => parse_shorthand_rule(&s).map_err(de::Error::custom),
            RuleRepr::Structured(r) => Ok(Self {
                matcher: r.matcher,
                action: r.action,
                no_resolve: r.no_resolve,
                comment: r.comment,
            }),
        }
    }
}

/// Parses a compact shorthand rule such as:
/// - `"domain_suffix:google.com -> proxy"`
/// - `"ip_cidr:10.0.0.0/8 -> direct [no_resolve]"`
/// - `"and(network:tcp, port:443) -> proxy"`
/// - `"match_all -> sub_rule:fallback"`
pub fn parse_shorthand_rule(input: &str) -> Result<RuleConfig> {
    let trimmed = input.trim();
    let (lhs, rhs_full) = trimmed
        .split_once("->")
        .ok_or_else(|| NebulaError::Config(format!("rule missing '->': {trimmed}")))?;

    let matcher = parse_matcher_expr(lhs.trim())?;
    let mut rhs = rhs_full.trim();
    let mut no_resolve = false;

    if let Some(bracket_idx) = rhs.rfind('[')
        && rhs.ends_with(']')
    {
        let flags_str = &rhs[bracket_idx + 1..rhs.len() - 1];
        for flag in flags_str
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match flag.to_ascii_lowercase().as_str() {
                "no_resolve" | "no-resolve" => no_resolve = true,
                other => {
                    return Err(NebulaError::Config(format!(
                        "unknown rule flag '{other}' in '{trimmed}'"
                    )));
                }
            }
        }
        rhs = rhs[..bracket_idx].trim();
    }

    let action = parse_action(rhs)?;
    Ok(RuleConfig {
        matcher,
        action,
        no_resolve,
        comment: None,
    })
}

fn parse_action(raw: &str) -> Result<RuleAction> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(NebulaError::Config("empty rule action".into()));
    }
    if let Some(name) = s
        .strip_prefix("sub_rule:")
        .or_else(|| s.strip_prefix("sub-rule:"))
    {
        let name = name.trim();
        if name.is_empty() {
            return Err(NebulaError::Config("empty sub_rule name".into()));
        }
        return Ok(RuleAction::SubRule(name.to_string()));
    }
    match s.to_ascii_lowercase().as_str() {
        "direct" => Ok(RuleAction::Direct),
        "reject" => Ok(RuleAction::Reject),
        "reject-drop" | "reject_drop" => Ok(RuleAction::RejectDrop),
        "dns" => Ok(RuleAction::Dns),
        _ => Ok(RuleAction::Outbound(s.to_string())),
    }
}

fn parse_matcher_expr(input: &str) -> Result<RuleMatcher> {
    let s = input.trim();
    if s.eq_ignore_ascii_case("match_all") || s.eq_ignore_ascii_case("match") || s == "*" {
        return Ok(RuleMatcher::MatchAll);
    }

    for (prefix, ctor) in [("and(", "and"), ("or(", "or"), ("not(", "not")] {
        if let Some(rest) = s
            .get(..prefix.len())
            .filter(|p| p.eq_ignore_ascii_case(prefix))
            .map(|_| &s[prefix.len()..])
            && let Some(inner) = rest.strip_suffix(')')
        {
            let parts = split_top_level_commas(inner)?;
            return match ctor {
                "and" => {
                    let mut items = Vec::with_capacity(parts.len());
                    for part in parts {
                        items.push(parse_matcher_expr(part)?);
                    }
                    Ok(RuleMatcher::And(items))
                }
                "or" => {
                    let mut items = Vec::with_capacity(parts.len());
                    for part in parts {
                        items.push(parse_matcher_expr(part)?);
                    }
                    Ok(RuleMatcher::Or(items))
                }
                "not" => {
                    if parts.len() != 1 {
                        return Err(NebulaError::Config(format!(
                            "not() expects exactly 1 argument: {s}"
                        )));
                    }
                    Ok(RuleMatcher::Not(Box::new(parse_matcher_expr(parts[0])?)))
                }
                _ => unreachable!(),
            };
        }
    }

    let (key, val) = s
        .split_once(':')
        .ok_or_else(|| NebulaError::Config(format!("invalid rule matcher expression: {s}")))?;
    let key = key.trim().to_ascii_lowercase();
    let val = val.trim();

    match key.as_str() {
        "domain" => Ok(RuleMatcher::Domain(val.to_string())),
        "domain_suffix" | "domain-suffix" => Ok(RuleMatcher::DomainSuffix(val.to_string())),
        "domain_keyword" | "domain-keyword" => Ok(RuleMatcher::DomainKeyword(val.to_string())),
        "domain_regex" | "domain-regex" => Ok(RuleMatcher::DomainRegex(val.to_string())),
        "ip_cidr" | "ip-cidr" => {
            let cidr: IpNet = val
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid ip_cidr '{val}': {e}")))?;
            Ok(RuleMatcher::IpCidr(cidr))
        }
        "src_ip_cidr" | "src-ip-cidr" => {
            let cidr: IpNet = val
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid src_ip_cidr '{val}': {e}")))?;
            Ok(RuleMatcher::SrcIpCidr(cidr))
        }
        "geoip" => Ok(RuleMatcher::GeoIp(val.to_ascii_uppercase())),
        "geosite" => Ok(RuleMatcher::GeoSite(val.to_ascii_lowercase())),
        "rule_set" | "rule-set" => Ok(RuleMatcher::RuleSet(val.to_string())),
        "port" => Ok(RuleMatcher::Port(PortSpec::from_str(val)?)),
        "src_port" | "src-port" => Ok(RuleMatcher::SrcPort(PortSpec::from_str(val)?)),
        "network" => Ok(RuleMatcher::Network(Network::from_str(val)?)),
        "inbound" => Ok(RuleMatcher::Inbound(val.to_string())),
        "process_name" | "process-name" => Ok(RuleMatcher::ProcessName(val.to_string())),
        "process_path" | "process-path" => Ok(RuleMatcher::ProcessPath(val.to_string())),
        "uid" => {
            let uid: u32 = val
                .parse()
                .map_err(|_| NebulaError::Config(format!("invalid uid '{val}'")))?;
            Ok(RuleMatcher::Uid(uid))
        }
        "sniffed_protocol" | "sniffed-protocol" | "protocol" => {
            let proto = match val.to_ascii_lowercase().as_str() {
                "tls" => SniffProtocol::Tls,
                "http" => SniffProtocol::Http,
                "quic" => SniffProtocol::Quic,
                other => {
                    return Err(NebulaError::Config(format!(
                        "invalid sniffed_protocol '{other}'"
                    )));
                }
            };
            Ok(RuleMatcher::SniffedProtocol(proto))
        }
        other => Err(NebulaError::Config(format!(
            "unknown rule matcher kind '{other}'"
        ))),
    }
}

fn split_top_level_commas(input: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;

    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(NebulaError::Config(format!("unbalanced ')' in '{input}'")));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                let part = input[start..idx].trim();
                if !part.is_empty() {
                    parts.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    if depth != 0 {
        return Err(NebulaError::Config(format!("unbalanced '(' in '{input}'")));
    }

    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}
