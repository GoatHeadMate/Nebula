//! Session metadata, process attribution, sniffing results, and resolution strategies.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::address::{Host, Network, TargetAddr};

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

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
    pub inbound_tag: String,
    /// Inbound protocol type (e.g., `mixed`, `tun`, `tproxy`).
    pub inbound_type: String,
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
    pub matched_rule: Option<String>,
    /// Chain of proxy groups/outbounds selected for forwarding.
    pub outbound_chain: Vec<String>,
    /// Timestamp when the session was created.
    pub created_at: DateTime<Utc>,
}

impl SessionMetadata {
    /// Creates a new session metadata object with a freshly assigned ID and timestamp.
    pub fn new(
        inbound_tag: impl Into<String>,
        inbound_type: impl Into<String>,
        network: Network,
        src_addr: SocketAddr,
        dst: TargetAddr,
    ) -> Self {
        Self {
            id: ConnId::next(),
            session_uuid: Uuid::new_v4(),
            inbound_tag: inbound_tag.into(),
            inbound_type: inbound_type.into(),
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
}
