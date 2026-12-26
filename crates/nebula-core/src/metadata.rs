//! Session metadata, process attribution, sniffing results, and resolution strategies.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::address::{Host, Network, TargetAddr};

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Reference-counted immutable string avoiding per-connection heap allocations for tags.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedStr(pub Arc<str>);

impl SharedStr {
    /// Returns the underlying string slice.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for SharedStr {
    #[inline]
    fn default() -> Self {
        Self(Arc::from(""))
    }
}

impl Deref for SharedStr {
    type Target = str;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SharedStr {
    #[inline]
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SharedStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for SharedStr {
    #[inline]
    fn from(s: &str) -> Self {
        Self(Arc::from(s))
    }
}

impl From<String> for SharedStr {
    #[inline]
    fn from(s: String) -> Self {
        Self(Arc::from(s))
    }
}

impl From<&String> for SharedStr {
    #[inline]
    fn from(s: &String) -> Self {
        Self(Arc::from(s.as_str()))
    }
}

impl From<Arc<str>> for SharedStr {
    #[inline]
    fn from(s: Arc<str>) -> Self {
        Self(s)
    }
}

impl From<&Arc<str>> for SharedStr {
    #[inline]
    fn from(s: &Arc<str>) -> Self {
        Self(Arc::clone(s))
    }
}

impl PartialEq<&str> for SharedStr {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for SharedStr {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Serialize for SharedStr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SharedStr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self(Arc::from(s)))
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Zero-syscall RFC 4122 v4 UUID derived from a one-time random process seed + `ConnId`.
#[inline]
fn fast_session_uuid(conn_id: u64) -> Uuid {
    static SEED: OnceLock<(u64, u64)> = OnceLock::new();
    let &(s0, s1) = SEED.get_or_init(|| {
        let b = *Uuid::new_v4().as_bytes();
        (
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            u64::from_le_bytes(b[8..16].try_into().unwrap()),
        )
    });
    let hi = splitmix64(s0 ^ conn_id);
    let lo = splitmix64(s1 ^ hi);
    let mut bytes = [0u8; 16];
    bytes[0..8].copy_from_slice(&hi.to_le_bytes());
    bytes[8..16].copy_from_slice(&lo.to_le_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 1
    Uuid::from_bytes(bytes)
}

/// Monotonically increasing connection identifier within a running kernel instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnId(pub u64);

impl ConnId {
    /// Allocates the next unique connection ID.
    pub fn next() -> Self {
        Self(NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed))
    }
}

impl std::fmt::Display for ConnId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Process information resolved from the local OS (e.g., Linux `/proc`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Operating system process identifier.
    pub pid: Option<u32>,
    /// Numeric user identifier owning the socket.
    pub uid: Option<u32>,
    /// Short executable/command name.
    pub name: Option<String>,
    /// Absolute path to the executable binary.
    pub path: Option<String>,
}

/// Protocols recognized by the Nebula sniffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SniffProtocol {
    /// TLS ClientHello over TCP.
    Tls,
    /// HTTP/1.x request over TCP.
    Http,
    /// QUIC Initial packet over UDP.
    Quic,
}

impl std::fmt::Display for SniffProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls => write!(f, "tls"),
            Self::Http => write!(f, "http"),
            Self::Quic => write!(f, "quic"),
        }
    }
}

/// Outcome of protocol sniffing on the initial bytes of a connection or packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SniffResult {
    /// Detected wire protocol.
    pub protocol: SniffProtocol,
    /// Extracted hostname (SNI or HTTP Host), if present.
    pub host: Option<String>,
    /// Negotiated or offered ALPN protocol, if present.
    pub alpn: Option<String>,
}

/// DNS address family selection and ordering strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ResolveStrategy {
    /// Return IPv4 addresses first, followed by IPv6 addresses.
    #[default]
    PreferIpv4,
    /// Return IPv6 addresses first, followed by IPv4 addresses.
    PreferIpv6,
    /// Only return IPv4 addresses.
    Ipv4Only,
    /// Only return IPv6 addresses.
    Ipv6Only,
    /// Return both families preserving upstream ordering.
    DualStack,
}

/// Full metadata describing an active or evaluated proxy session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionMetadata {
    /// Unique numeric connection ID.
    pub id: ConnId,
    /// Stable UUID for API and observability correlation.
    pub session_uuid: Uuid,
    /// Tag of the inbound listener that accepted this session.
    pub inbound_tag: SharedStr,
    /// Inbound protocol type (e.g., `mixed`, `tun`, `tproxy`).
    pub inbound_type: Cow<'static, str>,
    /// Inbound listener port (for `IN-PORT` rules and Clash API metadata).
    #[serde(default)]
    pub inbound_port: u16,
    /// Authenticated inbound username, if any (for `IN-USER` rules and Clash API metadata).
    #[serde(default)]
    pub inbound_user: Option<String>,
    /// Transport protocol (`tcp` or `udp`).
    pub network: Network,
    /// Client source socket address.
    pub src_addr: SocketAddr,
    /// Original destination target requested by the client.
    pub dst: TargetAddr,
    /// Real IP resolved by DNS or router lazy resolution.
    pub resolved_ip: Option<IpAddr>,
    /// All IPs returned by router lazy resolution (reused by dialer for multi-IP fallback).
    #[serde(skip)]
    pub resolved_ips: Vec<IpAddr>,
    /// Synthetic Fake-IP if the client targeted a Fake-IP pool address.
    pub fake_ip: Option<IpAddr>,
    /// Domain associated with `fake_ip`.
    pub fake_ip_domain: Option<String>,
    /// Protocol sniff result, if sniffing ran.
    pub sniff: Option<SniffResult>,
    /// Local OS process attribution, if available.
    pub process: Option<ProcessInfo>,
    /// Human-readable description of the matched routing rule.
    pub matched_rule: Option<SharedStr>,
    /// Clash/Mihomo rule type (e.g. `DOMAIN-SUFFIX`, `IP-CIDR`, `MATCH`).
    #[serde(default)]
    pub matched_rule_type: Option<SharedStr>,
    /// Clash/Mihomo rule payload (e.g. `google.com`, `10.0.0.0/8`).
    #[serde(default)]
    pub matched_rule_payload: Option<SharedStr>,
    /// Chain of proxy groups/outbounds selected for forwarding.
    pub outbound_chain: Vec<String>,
    /// Timestamp when the session was created.
    pub created_at: DateTime<Utc>,
}

impl SessionMetadata {
    /// Creates a new session metadata object with a freshly assigned ID and timestamp.
    pub fn new(
        inbound_tag: impl Into<SharedStr>,
        inbound_type: impl Into<Cow<'static, str>>,
        network: Network,
        src_addr: SocketAddr,
        dst: TargetAddr,
    ) -> Self {
        let id = ConnId::next();
        Self {
            id,
            session_uuid: fast_session_uuid(id.0),
            inbound_tag: inbound_tag.into(),
            inbound_type: inbound_type.into(),
            inbound_port: 0,
            inbound_user: None,
            network,
            src_addr,
            dst,
            resolved_ip: None,
            resolved_ips: Vec::new(),
            fake_ip: None,
            fake_ip_domain: None,
            sniff: None,
            process: None,
            matched_rule: None,
            matched_rule_type: None,
            matched_rule_payload: None,
            outbound_chain: Vec::new(),
            created_at: Utc::now(),
        }
    }

    /// Returns the most authoritative domain name known for this session.
    ///
    /// Priority order: sniffed hostname, destination domain, Fake-IP mapped domain.
    pub fn effective_domain(&self) -> Option<&str> {
        if let Some(host) = self.sniff.as_ref().and_then(|s| s.host.as_deref()) {
            return Some(host);
        }
        if let Some(domain) = self.dst.as_domain() {
            return Some(domain);
        }
        self.fake_ip_domain.as_deref()
    }

    /// Returns the most authoritative real IP address known for this session.
    ///
    /// Returns `resolved_ip` if present, otherwise the destination IP unless it is a Fake-IP.
    pub fn effective_ip(&self) -> Option<IpAddr> {
        if let Some(ip) = self.resolved_ip {
            return Some(ip);
        }
        if let Some(ip) = self.dst.as_ip()
            && self.fake_ip != Some(ip)
        {
            return Some(ip);
        }
        None
    }

    /// Returns the effective target address preferring [`Self::effective_domain`].
    pub fn effective_target(&self) -> TargetAddr {
        if let Some(domain) = self.effective_domain() {
            return TargetAddr::from_domain(domain, self.dst.port);
        }
        if let Some(ip) = self.effective_ip() {
            return TargetAddr {
                host: Host::Ip(ip),
                port: self.dst.port,
            };
        }
        self.dst.clone()
    }

    /// Borrows [`Self::dst`] when no sniffed or Fake-IP domain overrides it.
    #[inline]
    pub fn effective_target_cow(&self) -> Cow<'_, TargetAddr> {
        if self.sniff.as_ref().and_then(|s| s.host.as_deref()).is_some() {
            return Cow::Owned(self.effective_target());
        }
        if self.dst.as_domain().is_some() {
            return Cow::Borrowed(&self.dst);
        }
        if self.fake_ip_domain.is_some() {
            return Cow::Owned(self.effective_target());
        }
        if let Some(ip) = self.resolved_ip
            && self.dst.as_ip() != Some(ip)
        {
            return Cow::Owned(TargetAddr {
                host: Host::Ip(ip),
                port: self.dst.port,
            });
        }
        Cow::Borrowed(&self.dst)
    }
}
