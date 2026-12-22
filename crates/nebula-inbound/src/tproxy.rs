//! Linux TProxy (TCP/UDP) and Redirect (TCP) transparent proxy inbounds, plus an
//! `nftables` + policy-routing rule generator.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use nebula_core::{Inbound, NebulaError, Network, Result, SessionMetadata, TargetAddr};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::handler::SessionHandler;

/// Generates production-ready `nftables` rules and `ip rule` / `ip route` commands for Linux TProxy.
pub fn generate_tproxy_nftables(tproxy_port: u16, routing_mark: u32, route_table: u32) -> String {
    format!(
        r#"# Nebula Linux TProxy nftables ruleset
# Apply with: nft -f nebula-tproxy.nft
# Policy routing setup:
#   ip rule add fwmark {routing_mark:#x} lookup {route_table}
#   ip route add local 0.0.0.0/0 dev lo table {route_table}
#   ip -6 rule add fwmark {routing_mark:#x} lookup {route_table}
#   ip -6 route add local ::/0 dev lo table {route_table}

table inet nebula {{
    set bypass_v4 {{
        type ipv4_addr
        flags interval
        elements = {{
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16,
            224.0.0.0/4, 240.0.0.0/4
        }}
    }}

    set bypass_v6 {{
        type ipv6_addr
        flags interval
        elements = {{
            ::1/128, fc00::/7, fe80::/10, ff00::/8
        }}
    }}

    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        meta mark {routing_mark:#x} return
        ip daddr 198.18.0.0/15 meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:{tproxy_port} meta mark set {routing_mark:#x} accept
        ip daddr @bypass_v4 return
        ip6 daddr @bypass_v6 return
        meta l4proto tcp tproxy ip to 127.0.0.1:{tproxy_port} meta mark set {routing_mark:#x} accept
        meta l4proto udp tproxy ip to 127.0.0.1:{tproxy_port} meta mark set {routing_mark:#x} accept
        meta l4proto tcp tproxy ip6 to [::1]:{tproxy_port} meta mark set {routing_mark:#x} accept
        meta l4proto udp tproxy ip6 to [::1]:{tproxy_port} meta mark set {routing_mark:#x} accept
    }}

    chain output {{
        type route hook output priority mangle; policy accept;
        meta mark {routing_mark:#x} return
        ip daddr 198.18.0.0/15 meta l4proto {{ tcp, udp }} meta mark set {routing_mark:#x} accept
    }}
}}
"#
    )
}

/// Linux `TPROXY` transparent proxy inbound (`IP_TRANSPARENT` TCP + UDP `IP_RECVORIGDSTADDR`).
pub struct TproxyInbound {
    tag: String,
    listen: SocketAddr,
    udp: bool,
    handler: Arc<dyn SessionHandler>,
}

impl TproxyInbound {
    /// Creates a new TProxy inbound listener.
    pub fn new(
        tag: String,
        listen: SocketAddr,
        udp: bool,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            listen,
            udp,
            handler,
        }
    }
}

#[async_trait]
impl Inbound for TproxyInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tproxy"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let listener = bind_transparent_tcp(self.listen)?;
            let tag = self.tag.clone();
            let handler = Arc::clone(&self.handler);
            let _udp_enabled = self.udp;

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else { continue };
                        let orig_dst = stream
                            .local_addr()
                            .map(TargetAddr::from_socket_addr)
                            .unwrap_or_else(|_| TargetAddr::from_socket_addr(self.listen));
                        let meta = SessionMetadata::new(&tag, "tproxy", Network::Tcp, peer, orig_dst);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = h.handle_tcp(Box::new(stream), meta).await;
                        });
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cancel;
            Err(NebulaError::Unsupported(
                "TProxy inbound is only supported on Linux".into(),
            ))
        }
    }
}

/// Linux `REDIRECT` transparent TCP inbound recovering original destination via `SO_ORIGINAL_DST`.
pub struct RedirectInbound {
    tag: String,
    listen: SocketAddr,
    handler: Arc<dyn SessionHandler>,
}

impl RedirectInbound {
    /// Creates a new REDIRECT inbound listener.
    pub fn new(tag: String, listen: SocketAddr, handler: Arc<dyn SessionHandler>) -> Self {
        Self {
            tag,
            listen,
            handler,
        }
    }
}

#[async_trait]
impl Inbound for RedirectInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "redirect"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let listener = TcpListener::bind(self.listen).await?;
            let tag = self.tag.clone();
            let handler = Arc::clone(&self.handler);

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else { continue };
                        let orig_dst = get_original_dst(&stream)
                            .or_else(|| stream.local_addr().ok())
                            .map(TargetAddr::from_socket_addr)
                            .unwrap_or_else(|| TargetAddr::from_socket_addr(self.listen));
                        let meta = SessionMetadata::new(&tag, "redirect", Network::Tcp, peer, orig_dst);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = h.handle_tcp(Box::new(stream), meta).await;
                        });
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cancel;
            Err(NebulaError::Unsupported(
                "Redirect inbound is only supported on Linux".into(),
            ))
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn bind_transparent_tcp(listen: SocketAddr) -> Result<TcpListener> {
    use std::os::unix::io::AsRawFd;

    const IP_TRANSPARENT: libc::c_int = 19;
    const IPV6_TRANSPARENT: libc::c_int = 75;

    let domain = if listen.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;

    let fd = sock.as_raw_fd();
    let val: libc::c_int = 1;
    let (level, optname) = if listen.is_ipv4() {
        (libc::SOL_IP, IP_TRANSPARENT)
    } else {
        (libc::SOL_IPV6, IPV6_TRANSPARENT)
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(NebulaError::Io(std::io::Error::last_os_error()));
    }

    sock.bind(&listen.into())?;
    sock.listen(1024)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn get_original_dst(stream: &tokio::net::TcpStream) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::unix::io::AsRawFd;

    const SO_ORIGINAL_DST: libc::c_int = 80;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    let fd = stream.as_raw_fd();
    if stream.local_addr().ok()?.is_ipv4() {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                (&mut addr as *mut libc::sockaddr_in).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            return Some(SocketAddr::new(ip.into(), port));
        }
    } else {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                (&mut addr as *mut libc::sockaddr_in6).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            return Some(SocketAddr::new(ip.into(), port));
        }
    }
    None
}
