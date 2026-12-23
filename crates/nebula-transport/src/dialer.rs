//! TCP/UDP socket dialers supporting `SO_MARK`, `SO_BINDTODEVICE`, happy-eyeballs racing,
//! and outbound chaining via `dialer_proxy`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use futures::future::select_all;
use nebula_core::{
    DnsResolver, NebulaError, Outbound, ProxyStream, ResolveStrategy, Result, SessionMetadata,
    TargetAddr,
};
use parking_lot::RwLock;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;

/// Abstraction for establishing the base byte stream to an upstream server.
#[async_trait]
pub trait Dialer: Send + Sync {
    /// Connects a TCP-like stream to `dst`.
    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream>;
}

/// Direct OS socket dialer with optional Linux interface binding, routing mark, and DNS racing.
#[derive(Clone)]
pub struct DirectDialer {
    resolver: Option<Arc<dyn DnsResolver>>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    tcp_concurrent: bool,
    connect_timeout: Duration,
}

impl DirectDialer {
    /// Creates a new direct dialer.
    pub fn new(
        resolver: Option<Arc<dyn DnsResolver>>,
        interface: Option<String>,
        routing_mark: Option<u32>,
        tcp_concurrent: bool,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            resolver,
            interface,
            routing_mark,
            tcp_concurrent,
            connect_timeout,
        }
    }

    /// Resolves `dst` into socket addresses using the configured Nebula DNS resolver or OS fallback.
    pub async fn resolve_target(&self, dst: &TargetAddr) -> Result<Vec<SocketAddr>> {
        if let Some(ip) = dst.as_ip() {
            return Ok(vec![SocketAddr::new(ip, dst.port)]);
        }
        let domain = dst
            .as_domain()
            .ok_or_else(|| NebulaError::Protocol("missing destination host".into()))?;
        if let Some(resolver) = &self.resolver {
            let ips = resolver
                .resolve_ips(domain, ResolveStrategy::PreferIpv4)
                .await?;
            return Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, dst.port))
                .collect());
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, dst.port)).await?.collect();
        if addrs.is_empty() {
            return Err(NebulaError::Dns(format!(
                "no addresses resolved for {domain}"
            )));
        }
        Ok(addrs)
    }

    async fn connect_one(&self, addr: SocketAddr) -> Result<TcpStream> {
        if self.routing_mark.is_none() && self.interface.is_none() {
            let stream = timeout(self.connect_timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| NebulaError::Timeout(format!("TCP connect timeout to {addr}")))??;
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }

        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        let _ = sock.set_tcp_nodelay(true);
        sock.set_nonblocking(true)?;

        #[cfg(target_os = "linux")]
        {
            if let Some(mark) = self.routing_mark {
                sock.set_mark(mark)?;
            }
            if let Some(iface) = &self.interface {
                sock.bind_device(Some(iface.as_bytes()))?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self.routing_mark, &self.interface);
        }

        let std_stream: std::net::TcpStream = sock.into();
        let tcp_sock = TcpSocket::from_std_stream(std_stream);
        let stream = timeout(self.connect_timeout, tcp_sock.connect(addr))
            .await
            .map_err(|_| NebulaError::Timeout(format!("TCP connect timeout to {addr}")))??;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    /// Binds a non-blocking `std::net::UdpSocket` applying Linux `SO_MARK` and `SO_BINDTODEVICE`.
    pub fn bind_std_udp(&self, ipv4: bool) -> Result<std::net::UdpSocket> {
        self.bind_std_udp_inner(ipv4, false)
    }

    /// Binds a non-blocking `std::net::UdpSocket` matching `target`'s family and loopback scope.
    pub fn bind_std_udp_for(&self, target: SocketAddr) -> Result<std::net::UdpSocket> {
        self.bind_std_udp_inner(target.is_ipv4(), target.ip().is_loopback())
    }

    /// Dials a concrete `tokio::net::TcpStream` without boxing it into a trait object.
    pub async fn dial_tcp_native(
        &self,
        dst: &TargetAddr,
        meta: &SessionMetadata,
    ) -> Result<TcpStream> {
        // Pure-IP fast path avoids allocating a temporary Vec<SocketAddr>.
        if let Some(ip) = dst.as_ip() {
            return self.connect_one(SocketAddr::new(ip, dst.port)).await;
        }
        // Reuse router-resolved IPs (preserving full multi-IP fallback and racing)
        // when dialing the exact domain already resolved in this session.
        let addrs = if dst.as_domain().is_some()
            && !meta.resolved_ips.is_empty()
            && meta.effective_domain() == dst.as_domain()
        {
            meta.resolved_ips
                .iter()
                .map(|ip| SocketAddr::new(*ip, dst.port))
                .collect()
        } else {
            self.resolve_target(dst).await?
        };
        if !self.tcp_concurrent || addrs.len() == 1 {
            let mut last_err = NebulaError::Io(std::io::Error::other("no addresses to connect"));
            for addr in addrs {
                match self.connect_one(addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = e,
                }
            }
            return Err(last_err);
        }

        // Concurrent connect racing across resolved addresses.
        let mut futs = addrs
            .into_iter()
            .map(|addr| Box::pin(self.connect_one(addr)))
            .collect::<Vec<_>>();
        let mut last_err = NebulaError::Io(std::io::Error::other("all connects failed"));
        while !futs.is_empty() {
            let (res, _idx, remaining) = select_all(futs).await;
            futs = remaining;
            match res {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn bind_std_udp_inner(&self, ipv4: bool, loopback: bool) -> Result<std::net::UdpSocket> {
        let domain = if ipv4 { Domain::IPV4 } else { Domain::IPV6 };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_nonblocking(true)?;
        #[cfg(target_os = "linux")]
        {
            if let Some(mark) = self.routing_mark {
                sock.set_mark(mark)?;
            }
            if let Some(iface) = &self.interface {
                sock.bind_device(Some(iface.as_bytes()))?;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self.routing_mark, &self.interface);
        }
        let bind_addr = udp_bind_addr(!ipv4, loopback);
        sock.bind(&bind_addr.into())?;
        Ok(sock.into())
    }
}

fn udp_bind_addr(ipv6: bool, loopback: bool) -> SocketAddr {
    match (ipv6, loopback) {
        (false, true) => "127.0.0.1:0".parse().unwrap(),
        (false, false) => "0.0.0.0:0".parse().unwrap(),
        (true, true) => "[::1]:0".parse().unwrap(),
        (true, false) => "[::]:0".parse().unwrap(),
    }
}

#[async_trait]
impl Dialer for DirectDialer {
    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        Ok(Box::new(self.dial_tcp_native(dst, meta).await?))
    }
}

/// Dialer delegating connection establishment to another [`Outbound`] (`dialer_proxy`).
pub struct OutboundDialer {
    upstream: Arc<dyn Outbound>,
}

impl OutboundDialer {
    /// Wraps an outbound to be used as an underlying transport dialer.
    pub fn new(upstream: Arc<dyn Outbound>) -> Self {
        Self { upstream }
    }
}

#[async_trait]
impl Dialer for OutboundDialer {
    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        self.upstream.dial_tcp(dst, meta).await
    }
}

/// Shared late-bound weak map storing both static outbounds and built proxy groups.
/// Using `Weak` breaks the reference cycle between `RuntimeState.outbounds` and
/// outbounds that hold a `LateOutboundDialer`.
pub type OutboundMapSlot = Arc<RwLock<Weak<HashMap<String, Arc<dyn Outbound>>>>>;

/// Dialer resolving a `dialer_proxy` tag lazily at dial time so outbounds can tunnel
/// through proxy groups (`selector`, `url_test`, `fallback`, `load_balance`).
pub struct LateOutboundDialer {
    tag: String,
    lookup: OutboundMapSlot,
}

impl LateOutboundDialer {
    /// Creates a new late-binding outbound dialer referencing `tag`.
    pub fn new(tag: String, lookup: OutboundMapSlot) -> Self {
        Self { tag, lookup }
    }
}

#[async_trait]
impl Dialer for LateOutboundDialer {
    async fn dial_tcp(&self, dst: &TargetAddr, meta: &SessionMetadata) -> Result<ProxyStream> {
        let upstream = self
            .lookup
            .read()
            .upgrade()
            .and_then(|map| map.get(&self.tag).cloned())
            .ok_or_else(|| {
                NebulaError::Route(format!("dialer_proxy target '{}' not resolved", self.tag))
            })?;
        upstream.dial_tcp(dst, meta).await
    }
}

/// Binds a non-blocking UDP socket with optional Linux `SO_MARK` and `SO_BINDTODEVICE`.
pub fn bind_udp_socket(
    ipv6: bool,
    routing_mark: Option<u32>,
    interface: Option<&str>,
) -> Result<UdpSocket> {
    bind_udp_socket_for(None, ipv6, routing_mark, interface)
}

/// Binds a non-blocking UDP socket matching `target`'s loopback scope with optional Linux
/// `SO_MARK` and `SO_BINDTODEVICE`.
pub fn bind_udp_socket_for(
    target: Option<IpAddr>,
    ipv6: bool,
    routing_mark: Option<u32>,
    interface: Option<&str>,
) -> Result<UdpSocket> {
    let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;

    #[cfg(target_os = "linux")]
    {
        if let Some(mark) = routing_mark {
            sock.set_mark(mark)?;
        }
        if let Some(iface) = interface {
            sock.bind_device(Some(iface.as_bytes()))?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (routing_mark, interface);
    }

    let loopback = target.is_some_and(|ip| ip.is_loopback());
    let bind_addr = udp_bind_addr(ipv6, loopback);
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}
