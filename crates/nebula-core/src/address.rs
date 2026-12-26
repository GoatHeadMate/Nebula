//! Network address primitives and SOCKS5 address wire encoding.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::{NebulaError, Result};

/// Normalized domain name or IP address host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Host {
    /// IPv4 or IPv6 literal address.
    Ip(IpAddr),
    /// Normalized lowercase domain name without trailing dot.
    Domain(String),
}

impl Host {
    /// Constructs a normalized domain host (lowercased, trailing dot stripped).
    pub fn domain(domain: impl AsRef<str>) -> Self {
        Self::Domain(normalize_domain(domain.as_ref()))
    }

    /// Returns the IP address if this host is an IP literal.
    pub fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }

    /// Returns the domain string if this host is a domain name.
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(domain) => Some(domain.as_str()),
            Self::Ip(_) => None,
        }
    }

    /// Returns `true` if this host is a domain name.
    pub fn is_domain(&self) -> bool {
        matches!(self, Self::Domain(_))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(domain) => write!(f, "{domain}"),
        }
    }
}

impl From<IpAddr> for Host {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}

impl From<Ipv4Addr> for Host {
    fn from(ip: Ipv4Addr) -> Self {
        Self::Ip(IpAddr::V4(ip))
    }
}

impl From<Ipv6Addr> for Host {
    fn from(ip: Ipv6Addr) -> Self {
        Self::Ip(IpAddr::V6(ip))
    }
}

/// Normalizes a domain name to lowercase with surrounding whitespace and trailing dots removed.
pub fn normalize_domain(raw: &str) -> String {
    normalize_domain_cow(raw).into_owned()
}

/// Normalizes a domain name without allocating when already lowercase.
#[inline]
pub fn normalize_domain_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim().trim_end_matches('.');
    if !trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(trimmed.to_ascii_lowercase())
    }
}

/// Target endpoint combining a [`Host`] and TCP/UDP port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetAddr {
    /// Destination host (domain or IP).
    pub host: Host,
    /// Destination port.
    pub port: u16,
}

impl TargetAddr {
    /// Creates a target address from an IP socket address.
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            host: Host::Ip(addr.ip()),
            port: addr.port(),
        }
    }

    /// Creates a target address from a domain name (normalized) and port.
    pub fn from_domain(domain: impl AsRef<str>, port: u16) -> Self {
        Self {
            host: Host::domain(domain),
            port,
        }
    }

    /// Returns the IP address if the host is an IP literal.
    pub fn as_ip(&self) -> Option<IpAddr> {
        self.host.as_ip()
    }

    /// Returns the domain name if the host is a domain.
    pub fn as_domain(&self) -> Option<&str> {
        self.host.as_domain()
    }

    /// Returns `true` if the host is a domain name.
    pub fn is_domain(&self) -> bool {
        self.host.is_domain()
    }

    /// Encodes this address using SOCKS5 ATYP + ADDR + PORT wire format.
    pub fn encode_socks5(&self, buf: &mut BytesMut) -> Result<()> {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                buf.put_u8(0x01);
                buf.put_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                buf.put_u8(0x04);
                buf.put_slice(&ip.octets());
            }
            Host::Domain(domain) => {
                let bytes = domain.as_bytes();
                let len = u8::try_from(bytes.len()).map_err(|_| {
                    NebulaError::Protocol(format!("domain length exceeds 255 bytes: {domain}"))
                })?;
                if len == 0 {
                    return Err(NebulaError::Protocol(
                        "empty domain in SOCKS5 address".into(),
                    ));
                }
                buf.put_u8(0x03);
                buf.put_u8(len);
                buf.put_slice(bytes);
            }
        }
        buf.put_u16(self.port);
        Ok(())
    }

    /// Decodes a SOCKS5 ATYP + ADDR + PORT address from an async reader.
    pub async fn decode_socks5<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let atyp = reader.read_u8().await?;
        let host = match atyp {
            0x01 => {
                let mut octets = [0u8; 4];
                reader.read_exact(&mut octets).await?;
                Host::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            0x03 => {
                let len = reader.read_u8().await? as usize;
                if len == 0 {
                    return Err(NebulaError::Protocol(
                        "empty domain in SOCKS5 address".into(),
                    ));
                }
                let mut domain_bytes = [0u8; 255];
                reader.read_exact(&mut domain_bytes[..len]).await?;
                let domain = std::str::from_utf8(&domain_bytes[..len])
                    .map_err(|e| NebulaError::Protocol(format!("invalid UTF-8 domain: {e}")))?;
                Host::domain(domain)
            }
            0x04 => {
                let mut octets = [0u8; 16];
                reader.read_exact(&mut octets).await?;
                Host::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            other => {
                return Err(NebulaError::Protocol(format!(
                    "unsupported SOCKS5 ATYP: {other:#x}"
                )));
            }
        };
        let port = reader.read_u16().await?;
        Ok(Self { host, port })
    }
}

impl From<SocketAddr> for TargetAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::from_socket_addr(addr)
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{ip}:{}", self.port),
            Host::Domain(domain) => write!(f, "{domain}:{}", self.port),
        }
    }
}

impl FromStr for TargetAddr {
    type Err = NebulaError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Ok(sock) = s.parse::<SocketAddr>() {
            return Ok(Self::from_socket_addr(sock));
        }
        let (host_str, port_str) = if let Some(rest) = s.strip_prefix('[') {
            let (inside, after) = rest
                .split_once(']')
                .ok_or_else(|| NebulaError::Protocol(format!("invalid IPv6 target: {s}")))?;
            let port_part = after
                .strip_prefix(':')
                .ok_or_else(|| NebulaError::Protocol(format!("missing port in target: {s}")))?;
            (inside, port_part)
        } else {
            s.rsplit_once(':')
                .ok_or_else(|| NebulaError::Protocol(format!("missing port in target: {s}")))?
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| NebulaError::Protocol(format!("invalid port in target: {s}")))?;
        if host_str.is_empty() {
            return Err(NebulaError::Protocol(format!("empty host in target: {s}")));
        }
        let host = if let Ok(ip) = host_str.parse::<IpAddr>() {
            Host::Ip(ip)
        } else {
            Host::domain(host_str)
        };
        Ok(Self { host, port })
    }
}

/// Transport network protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// TCP stream connection.
    Tcp,
    /// UDP datagram session.
    Udp,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
        }
    }
}

impl FromStr for Network {
    type Err = NebulaError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            other => Err(NebulaError::Protocol(format!("invalid network: {other}"))),
        }
    }
}
