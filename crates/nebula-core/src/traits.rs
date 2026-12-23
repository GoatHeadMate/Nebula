//! Core async traits implemented by Nebula inbounds, outbounds, and DNS resolvers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::address::TargetAddr;
use crate::error::Result;
use crate::metadata::{ResolveStrategy, SessionMetadata};
use crate::stream::{PacketConn, ProxyStream};

/// Outbound protocol handler capable of dialing TCP streams and optionally UDP associations.
#[async_trait]
pub trait Outbound: Send + Sync {
    /// Unique configuration tag for this outbound.
    fn tag(&self) -> &str;
    /// Protocol kind identifier (e.g., `direct`, `shadowsocks`, `vless`).
    fn kind(&self) -> &'static str;
    /// Returns `true` if this outbound supports UDP relay.
    fn supports_udp(&self) -> bool;
    /// Establishes a TCP stream to `dst`.
    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream>;
    /// Optional native `TcpStream` fast path avoiding `Box<dyn AsyncStream>` dynamic dispatch.
    async fn dial_tcp_native(
        &self,
        _dst: &TargetAddr,
        _meta: &SessionMetadata,
    ) -> Option<Result<tokio::net::TcpStream>> {
        None
    }
    /// Establishes a UDP packet association targeting `dst`.
    async fn dial_udp(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<Box<dyn PacketConn>>;
}

/// DNS resolver interface shared between DNS server, router, and outbounds.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolves `host` according to `strategy`.
    async fn resolve_ips(&self, host: &str, strategy: ResolveStrategy) -> Result<Vec<IpAddr>>;
    /// Resolves IPv4 `A` records for `host`.
    async fn resolve_v4(&self, host: &str) -> Result<Vec<Ipv4Addr>>;
    /// Resolves IPv6 `AAAA` records for `host`.
    async fn resolve_v6(&self, host: &str) -> Result<Vec<Ipv6Addr>>;
    /// Looks up the original domain mapped to a Fake-IP, if any.
    fn lookup_fake_ip(&self, ip: IpAddr) -> Option<String>;
    /// Returns `true` if `ip` belongs to the configured Fake-IP pool.
    fn is_fake_ip(&self, ip: IpAddr) -> bool;
    /// Forwards a raw DNS wire-format query and returns the wire-format response.
    async fn exchange_raw(&self, query: &[u8]) -> Result<Vec<u8>>;
}

/// Inbound listener accepting client connections or packets.
#[async_trait]
pub trait Inbound: Send + Sync {
    /// Unique configuration tag for this inbound.
    fn tag(&self) -> &str;
    /// Inbound protocol kind (e.g., `mixed`, `socks5`, `tun`).
    fn kind(&self) -> &'static str;
    /// Starts the inbound accept loop until `cancel` is triggered.
    async fn start(&self, cancel: CancellationToken) -> Result<()>;
}
