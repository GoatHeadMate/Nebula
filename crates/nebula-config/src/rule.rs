//! Routing rule AST, port specifications, and compact shorthand rule parser.

use std::fmt;
use std::str::FromStr;

use ipnet::IpNet;
use nebula_core::{NebulaError, Network, Result, SniffProtocol};
use serde::{Deserialize, Deserializer, Serialize, de};

/// Single port, inclusive port range, or list of port specs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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
    /// Matches if any inner specification matches (e.g., `80/443` or `80,443,8000-9000`).
    List(Vec<PortSpec>),
}

impl PortSpec {
    /// Returns `true` if `port` matches this specification.
    pub fn matches(&self, port: u16) -> bool {
        match self {
            Self::Single(p) => port == *p,
            Self::Range { start, end } => port >= *start && port <= *end,
            Self::List(items) => items.iter().any(|item| item.matches(port)),
        }
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Single(p) => write!(f, "{p}"),
            Self::Range { start, end } => write!(f, "{start}-{end}"),
            Self::List(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        write!(f, "/")?;
                    }
                    write!(f, "{item}")?;
                }
                Ok(())
            }
        }
    }
}

impl FromStr for PortSpec {
    type Err = NebulaError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.contains('/') || s.contains(',') {
            let mut items = Vec::new();
            for part in s.split(['/', ',']) {
                let p = part.trim();
                if !p.is_empty() {
                    items.push(parse_single_or_range_port(p)?);
                }
            }
            if items.is_empty() {
                return Err(NebulaError::Config(format!("empty port list: {s}")));
            }
            if items.len() == 1 {
                return Ok(items.pop().unwrap());
            }
            return Ok(Self::List(items));
        }
        parse_single_or_range_port(s)
    }
}

fn parse_single_or_range_port(s: &str) -> Result<PortSpec> {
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
        Ok(PortSpec::Range { start, end })
    } else {
        let port: u16 = s
            .parse()
            .map_err(|_| NebulaError::Config(format!("invalid port: {s}")))?;
        Ok(PortSpec::Single(port))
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
            Self::List(_) => serializer.serialize_str(&self.to_string()),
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
    /// Wildcard match against domain (`*` matches one label, `?` matches one char).
    DomainWildcard(String),
    /// Destination IP CIDR match.
    IpCidr(IpNet),
    /// Source IP CIDR match.
    SrcIpCidr(IpNet),
    /// Destination IP suffix mask match (lowest prefix_len bits).
    IpSuffix(IpNet),
    /// Source IP suffix mask match (lowest prefix_len bits).
    SrcIpSuffix(IpNet),
    /// GeoIP country ISO code (e.g., `CN`, `US`).
    GeoIp(String),
    /// Source GeoIP country ISO code.
    SrcGeoIp(String),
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
    /// Inbound listener tag (`IN-NAME`).
    Inbound(String),
    /// Inbound listener protocol type (`IN-TYPE`).
    InType(String),
    /// Inbound listener port (`IN-PORT`).
    InPort(PortSpec),
    /// Inbound authenticated username (`IN-USER`).
    InUser(String),
    /// Exact or case-insensitive local process name.
    ProcessName(String),
    /// Regular expression match against local process name.
    ProcessNameRegex(String),
    /// Local process executable path prefix/exact match.
    ProcessPath(String),
    /// Regular expression match against local process executable path.
    ProcessPathRegex(String),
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
    /// Explicit unsupported Mihomo rule marker (never matches, emits validation warning).
    Unsupported(String),
    /// Matches every session unconditionally.
    MatchAll,
}

impl RuleMatcher {
    /// Returns the Mihomo/Clash rule type string and payload string for `/rules` and `/connections`.
    pub fn clash_type_and_payload(&self) -> (&'static str, String) {
        match self {
            Self::Domain(v) => ("DOMAIN", v.clone()),
            Self::DomainSuffix(v) => ("DOMAIN-SUFFIX", v.clone()),
            Self::DomainKeyword(v) => ("DOMAIN-KEYWORD", v.clone()),
            Self::DomainRegex(v) => ("DOMAIN-REGEX", v.clone()),
            Self::DomainWildcard(v) => ("DOMAIN-WILDCARD", v.clone()),
            Self::IpCidr(v) => (if v.addr().is_ipv6() { "IP-CIDR6" } else { "IP-CIDR" }, v.to_string()),
            Self::SrcIpCidr(v) => ("SRC-IP-CIDR", v.to_string()),
            Self::IpSuffix(v) => ("IP-SUFFIX", v.to_string()),
            Self::SrcIpSuffix(v) => ("SRC-IP-SUFFIX", v.to_string()),
            Self::GeoIp(v) => ("GEOIP", v.clone()),
            Self::SrcGeoIp(v) => ("SRC-GEOIP", v.clone()),
            Self::GeoSite(v) => ("GEOSITE", v.clone()),
            Self::RuleSet(v) => ("RULE-SET", v.clone()),
            Self::Port(v) => ("DST-PORT", v.to_string()),
            Self::SrcPort(v) => ("SRC-PORT", v.to_string()),
            Self::Network(v) => ("NETWORK", v.to_string()),
            Self::Inbound(v) => ("IN-NAME", v.clone()),
            Self::InType(v) => ("IN-TYPE", v.clone()),
            Self::InPort(v) => ("IN-PORT", v.to_string()),
            Self::InUser(v) => ("IN-USER", v.clone()),
            Self::ProcessName(v) => ("PROCESS-NAME", v.clone()),
            Self::ProcessNameRegex(v) => ("PROCESS-NAME-REGEX", v.clone()),
            Self::ProcessPath(v) => ("PROCESS-PATH", v.clone()),
            Self::ProcessPathRegex(v) => ("PROCESS-PATH-REGEX", v.clone()),
            Self::Uid(v) => ("UID", v.to_string()),
            Self::SniffedProtocol(v) => ("PROTOCOL", v.to_string()),
            Self::And(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .map(|m| {
                        let (t, p) = m.clash_type_and_payload();
                        format!("({t},{p})")
                    })
                    .collect();
                ("AND", format!("({})", parts.join(",")))
            }
            Self::Or(items) => {
                let parts: Vec<String> = items
                    .iter()
                    .map(|m| {
                        let (t, p) = m.clash_type_and_payload();
                        format!("({t},{p})")
                    })
                    .collect();
                ("OR", format!("({})", parts.join(",")))
            }
            Self::Not(inner) => {
                let (t, p) = inner.clash_type_and_payload();
                ("NOT", format!("(({t},{p}))"))
            }
            Self::Unsupported(raw) => ("UNSUPPORTED", raw.clone()),
            Self::MatchAll => ("MATCH", String::new()),
        }
    }
}

impl fmt::Display for RuleMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(v) => write!(f, "domain:{v}"),
            Self::DomainSuffix(v) => write!(f, "domain_suffix:{v}"),
            Self::DomainKeyword(v) => write!(f, "domain_keyword:{v}"),
            Self::DomainRegex(v) => write!(f, "domain_regex:{v}"),
            Self::DomainWildcard(v) => write!(f, "domain_wildcard:{v}"),
            Self::IpCidr(v) => write!(f, "ip_cidr:{v}"),
            Self::SrcIpCidr(v) => write!(f, "src_ip_cidr:{v}"),
            Self::IpSuffix(v) => write!(f, "ip_suffix:{v}"),
            Self::SrcIpSuffix(v) => write!(f, "src_ip_suffix:{v}"),
            Self::GeoIp(v) => write!(f, "geoip:{v}"),
            Self::SrcGeoIp(v) => write!(f, "src_geoip:{v}"),
            Self::GeoSite(v) => write!(f, "geosite:{v}"),
            Self::RuleSet(v) => write!(f, "rule_set:{v}"),
            Self::Port(v) => write!(f, "port:{v}"),
            Self::SrcPort(v) => write!(f, "src_port:{v}"),
            Self::Network(v) => write!(f, "network:{v}"),
            Self::Inbound(v) => write!(f, "inbound:{v}"),
            Self::InType(v) => write!(f, "in_type:{v}"),
            Self::InPort(v) => write!(f, "in_port:{v}"),
            Self::InUser(v) => write!(f, "in_user:{v}"),
            Self::ProcessName(v) => write!(f, "process_name:{v}"),
            Self::ProcessNameRegex(v) => write!(f, "process_name_regex:{v}"),
            Self::ProcessPath(v) => write!(f, "process_path:{v}"),
            Self::ProcessPathRegex(v) => write!(f, "process_path_regex:{v}"),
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
            Self::Unsupported(raw) => write!(f, "unsupported:{raw}"),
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
    /// Match recorded, but continue evaluating subsequent rules (Mihomo `PASS`).
    Pass,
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
            Self::Pass => write!(f, "pass"),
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
        "direct" | "compatible" => Ok(RuleAction::Direct),
        "reject" => Ok(RuleAction::Reject),
        "reject-drop" | "reject_drop" => Ok(RuleAction::RejectDrop),
        "pass" => Ok(RuleAction::Pass),
        "dns" => Ok(RuleAction::Dns),
        _ => Ok(RuleAction::Outbound(s.to_string())),
    }
}

/// Parses a Clash/Mihomo CSV rule such as:
/// - `"MATCH,Proxy"`
/// - `"DOMAIN-SUFFIX,google.com,Proxy"`
/// - `"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"`
/// - `"AND,((NETWORK,UDP),(DST-PORT,443)),REJECT-DROP"`
/// - `"SUB-RULE,(NETWORK,TCP),tcp_chain"`
pub fn parse_clash_rule(input: &str) -> Result<RuleConfig> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NebulaError::Config("empty clash rule".into()));
    }
    let parts = split_top_level_commas(trimmed)?;
    if parts.len() < 2 {
        return Err(NebulaError::Config(format!(
            "invalid clash rule (expected at least 2 comma-separated fields): {trimmed}"
        )));
    }
    let rtype = parts[0].trim().to_ascii_uppercase();
    if rtype == "MATCH" {
        return Ok(RuleConfig {
            matcher: RuleMatcher::MatchAll,
            action: parse_action(parts[1])?,
            no_resolve: false,
            comment: None,
        });
    }
    if parts.len() < 3 {
        return Err(NebulaError::Config(format!(
            "invalid clash rule '{trimmed}': missing target action"
        )));
    }

    let payload = parts[1].trim();
    let target = parts[2].trim();
    let mut no_resolve = false;
    let mut is_src = false;
    for flag in parts.iter().skip(3) {
        match flag.trim().to_ascii_lowercase().as_str() {
            "no-resolve" | "no_resolve" => no_resolve = true,
            "src" => is_src = true,
            "" => {}
            _ => {}
        }
    }

    if rtype == "SUB-RULE" {
        let inner = strip_outer_parens(payload);
        let matcher = parse_clash_matcher_expr(inner)?;
        return Ok(RuleConfig {
            matcher,
            action: RuleAction::SubRule(target.to_string()),
            no_resolve,
            comment: None,
        });
    }

    let matcher = parse_clash_matcher(&rtype, payload, is_src)?;
    let action = parse_action(target)?;
    Ok(RuleConfig {
        matcher,
        action,
        no_resolve,
        comment: None,
    })
}

fn strip_outer_parens(s: &str) -> &str {
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        let mut depth = 0usize;
        for (i, ch) in inner.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    if depth == 0 {
                        return s;
                    }
                    depth -= 1;
                }
                _ => {
                    let _ = i;
                }
            }
        }
        if depth == 0 {
            return inner.trim();
        }
    }
    s
}

const MAX_MATCHER_DEPTH: usize = 32;

fn parse_clash_matcher_expr(expr: &str) -> Result<RuleMatcher> {
    parse_clash_matcher_expr_depth(expr, 0)
}

fn parse_clash_matcher_expr_depth(expr: &str, depth: usize) -> Result<RuleMatcher> {
    if depth > MAX_MATCHER_DEPTH {
        return Err(NebulaError::Config(format!(
            "rule matcher nesting exceeds max depth {MAX_MATCHER_DEPTH}"
        )));
    }
    let s = strip_outer_parens(expr);
    let (rtype, payload) = s
        .split_once(',')
        .ok_or_else(|| NebulaError::Config(format!("invalid clash logical sub-rule: {expr}")))?;
    let rtype = rtype.trim().to_ascii_uppercase();
    let payload = payload.trim();
    // Handle optional trailing ",src" or ",no-resolve" inside sub-exprs.
    let mut is_src = false;
    let payload = if let Some(idx) = payload.rfind(',') {
        let tail = payload[idx + 1..].trim();
        if tail.eq_ignore_ascii_case("src") {
            is_src = true;
            payload[..idx].trim()
        } else if tail.eq_ignore_ascii_case("no-resolve")
            || tail.eq_ignore_ascii_case("no_resolve")
        {
            payload[..idx].trim()
        } else {
            payload
        }
    } else {
        payload
    };
    parse_clash_matcher_depth(&rtype, payload, is_src, depth)
}

fn parse_clash_matcher(rtype: &str, payload: &str, is_src: bool) -> Result<RuleMatcher> {
    parse_clash_matcher_depth(rtype, payload, is_src, 0)
}

fn parse_clash_matcher_depth(
    rtype: &str,
    payload: &str,
    is_src: bool,
    depth: usize,
) -> Result<RuleMatcher> {
    if depth > MAX_MATCHER_DEPTH {
        return Err(NebulaError::Config(format!(
            "rule matcher nesting exceeds max depth {MAX_MATCHER_DEPTH}"
        )));
    }
    match rtype {
        "DOMAIN" => Ok(RuleMatcher::Domain(payload.to_string())),
        "DOMAIN-SUFFIX" => Ok(RuleMatcher::DomainSuffix(payload.to_string())),
        "DOMAIN-KEYWORD" => Ok(RuleMatcher::DomainKeyword(payload.to_string())),
        "DOMAIN-REGEX" => Ok(RuleMatcher::DomainRegex(payload.to_string())),
        "DOMAIN-WILDCARD" => Ok(RuleMatcher::DomainWildcard(payload.to_string())),
        "IP-CIDR" | "IP-CIDR6" => {
            let cidr: IpNet = payload
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid {rtype} '{payload}': {e}")))?;
            Ok(if is_src {
                RuleMatcher::SrcIpCidr(cidr)
            } else {
                RuleMatcher::IpCidr(cidr)
            })
        }
        "SRC-IP-CIDR" => {
            let cidr: IpNet = payload
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid SRC-IP-CIDR '{payload}': {e}")))?;
            Ok(RuleMatcher::SrcIpCidr(cidr))
        }
        "IP-SUFFIX" => {
            let cidr: IpNet = payload
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid IP-SUFFIX '{payload}': {e}")))?;
            Ok(if is_src {
                RuleMatcher::SrcIpSuffix(cidr)
            } else {
                RuleMatcher::IpSuffix(cidr)
            })
        }
        "SRC-IP-SUFFIX" => {
            let cidr: IpNet = payload.parse().map_err(|e| {
                NebulaError::Config(format!("invalid SRC-IP-SUFFIX '{payload}': {e}"))
            })?;
            Ok(RuleMatcher::SrcIpSuffix(cidr))
        }
        "GEOIP" => Ok(if is_src {
            RuleMatcher::SrcGeoIp(payload.to_ascii_uppercase())
        } else {
            RuleMatcher::GeoIp(payload.to_ascii_uppercase())
        }),
        "SRC-GEOIP" => Ok(RuleMatcher::SrcGeoIp(payload.to_ascii_uppercase())),
        "GEOSITE" => Ok(RuleMatcher::GeoSite(payload.to_ascii_lowercase())),
        "RULE-SET" => Ok(RuleMatcher::RuleSet(payload.to_string())),
        "DST-PORT" => Ok(RuleMatcher::Port(PortSpec::from_str(payload)?)),
        "SRC-PORT" => Ok(RuleMatcher::SrcPort(PortSpec::from_str(payload)?)),
        "NETWORK" => Ok(RuleMatcher::Network(Network::from_str(payload)?)),
        "IN-NAME" => Ok(RuleMatcher::Inbound(payload.to_string())),
        "IN-TYPE" => Ok(RuleMatcher::InType(payload.to_ascii_lowercase())),
        "IN-PORT" => Ok(RuleMatcher::InPort(PortSpec::from_str(payload)?)),
        "IN-USER" => Ok(RuleMatcher::InUser(payload.to_string())),
        "PROCESS-NAME" => Ok(RuleMatcher::ProcessName(payload.to_string())),
        "PROCESS-NAME-REGEX" => Ok(RuleMatcher::ProcessNameRegex(payload.to_string())),
        "PROCESS-PATH" => Ok(RuleMatcher::ProcessPath(payload.to_string())),
        "PROCESS-PATH-REGEX" => Ok(RuleMatcher::ProcessPathRegex(payload.to_string())),
        "UID" => {
            let uid: u32 = payload
                .parse()
                .map_err(|_| NebulaError::Config(format!("invalid UID '{payload}'")))?;
            Ok(RuleMatcher::Uid(uid))
        }
        "AND" => {
            let inner = strip_outer_parens(payload);
            let parts = split_top_level_commas(inner)?;
            let mut items = Vec::with_capacity(parts.len());
            for p in parts {
                items.push(parse_clash_matcher_expr_depth(p, depth + 1)?);
            }
            Ok(RuleMatcher::And(items))
        }
        "OR" => {
            let inner = strip_outer_parens(payload);
            let parts = split_top_level_commas(inner)?;
            let mut items = Vec::with_capacity(parts.len());
            for p in parts {
                items.push(parse_clash_matcher_expr_depth(p, depth + 1)?);
            }
            Ok(RuleMatcher::Or(items))
        }
        "NOT" => {
            let inner = strip_outer_parens(payload);
            Ok(RuleMatcher::Not(Box::new(parse_clash_matcher_expr_depth(
                inner,
                depth + 1,
            )?)))
        }
        "MATCH" => Ok(RuleMatcher::MatchAll),
        other => Ok(RuleMatcher::Unsupported(format!("{other},{payload}"))),
    }
}

fn parse_matcher_expr(input: &str) -> Result<RuleMatcher> {
    parse_matcher_expr_depth(input, 0)
}

fn parse_matcher_expr_depth(input: &str, depth: usize) -> Result<RuleMatcher> {
    if depth > MAX_MATCHER_DEPTH {
        return Err(NebulaError::Config(format!(
            "rule matcher nesting exceeds max depth {MAX_MATCHER_DEPTH}"
        )));
    }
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
                        items.push(parse_matcher_expr_depth(part, depth + 1)?);
                    }
                    Ok(RuleMatcher::And(items))
                }
                "or" => {
                    let mut items = Vec::with_capacity(parts.len());
                    for part in parts {
                        items.push(parse_matcher_expr_depth(part, depth + 1)?);
                    }
                    Ok(RuleMatcher::Or(items))
                }
                "not" => {
                    if parts.len() != 1 {
                        return Err(NebulaError::Config(format!(
                            "not() expects exactly 1 argument: {s}"
                        )));
                    }
                    Ok(RuleMatcher::Not(Box::new(parse_matcher_expr_depth(
                        parts[0],
                        depth + 1,
                    )?)))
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
        "domain_wildcard" | "domain-wildcard" => Ok(RuleMatcher::DomainWildcard(val.to_string())),
        "ip_cidr" | "ip-cidr" | "ip-cidr6" | "ip_cidr6" => {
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
        "ip_suffix" | "ip-suffix" => {
            let cidr: IpNet = val
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid ip_suffix '{val}': {e}")))?;
            Ok(RuleMatcher::IpSuffix(cidr))
        }
        "src_ip_suffix" | "src-ip-suffix" => {
            let cidr: IpNet = val
                .parse()
                .map_err(|e| NebulaError::Config(format!("invalid src_ip_suffix '{val}': {e}")))?;
            Ok(RuleMatcher::SrcIpSuffix(cidr))
        }
        "geoip" => Ok(RuleMatcher::GeoIp(val.to_ascii_uppercase())),
        "src_geoip" | "src-geoip" => Ok(RuleMatcher::SrcGeoIp(val.to_ascii_uppercase())),
        "geosite" => Ok(RuleMatcher::GeoSite(val.to_ascii_lowercase())),
        "rule_set" | "rule-set" => Ok(RuleMatcher::RuleSet(val.to_string())),
        "port" | "dst_port" | "dst-port" => Ok(RuleMatcher::Port(PortSpec::from_str(val)?)),
        "src_port" | "src-port" => Ok(RuleMatcher::SrcPort(PortSpec::from_str(val)?)),
        "network" => Ok(RuleMatcher::Network(Network::from_str(val)?)),
        "inbound" | "in_name" | "in-name" => Ok(RuleMatcher::Inbound(val.to_string())),
        "in_type" | "in-type" => Ok(RuleMatcher::InType(val.to_ascii_lowercase())),
        "in_port" | "in-port" => Ok(RuleMatcher::InPort(PortSpec::from_str(val)?)),
        "in_user" | "in-user" => Ok(RuleMatcher::InUser(val.to_string())),
        "process_name" | "process-name" => Ok(RuleMatcher::ProcessName(val.to_string())),
        "process_name_regex" | "process-name-regex" => {
            Ok(RuleMatcher::ProcessNameRegex(val.to_string()))
        }
        "process_path" | "process-path" => Ok(RuleMatcher::ProcessPath(val.to_string())),
        "process_path_regex" | "process-path-regex" => {
            Ok(RuleMatcher::ProcessPathRegex(val.to_string()))
        }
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
