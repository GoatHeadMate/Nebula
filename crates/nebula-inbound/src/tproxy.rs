//! Linux TProxy (TCP/UDP) and Redirect (TCP) transparent proxy inbounds, plus an
//! `nftables` + policy-routing rule generator.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use nebula_core::{Inbound, NebulaError, Packet, PacketConn, Result};
#[cfg(target_os = "linux")]
use nebula_core::{Network, SessionMetadata, TargetAddr};
#[cfg(target_os = "linux")]
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
#[cfg(target_os = "linux")]
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, mpsc};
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
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    listen: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    udp: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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

            let udp_task = if self.udp {
                let udp_sock = Arc::new(bind_transparent_udp(self.listen)?);
                let udp_tag = self.tag.clone();
                let udp_handler = Arc::clone(&self.handler);
                let udp_cancel = cancel.clone();
                Some(tokio::spawn(async move {
                    run_tproxy_udp_loop(udp_tag, udp_sock, udp_handler, udp_cancel).await;
                }))
            } else {
                None
            };

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let orig_dst = stream
                            .local_addr()
                            .map(TargetAddr::from_socket_addr)
                            .unwrap_or_else(|_| TargetAddr::from_socket_addr(self.listen));
                        let meta = SessionMetadata::new(&tag, "tproxy", Network::Tcp, peer, orig_dst);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = h.handle_tcp_native(stream, meta).await;
                        });
                    }
                }
            }
            if let Some(t) = udp_task {
                let _ = t.await;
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
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    listen: SocketAddr,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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
                        let Ok((stream, peer)) = res else {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let orig_dst = get_original_dst(&stream)
                            .or_else(|| stream.local_addr().ok())
                            .map(TargetAddr::from_socket_addr)
                            .unwrap_or_else(|| TargetAddr::from_socket_addr(self.listen));
                        let meta = SessionMetadata::new(&tag, "redirect", Network::Tcp, peer, orig_dst);
                        let h = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let _ = h.handle_tcp_native(stream, meta).await;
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

/// Decodes a raw `sockaddr_in` payload from `IP_ORIGDSTADDR` ancillary data.
pub fn parse_orig_dst_v4(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 8 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
    Some(SocketAddr::new(ip.into(), port))
}

/// Decodes a raw `sockaddr_in6` payload from `IPV6_ORIGDSTADDR` ancillary data.
pub fn parse_orig_dst_v6(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 24 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&bytes[8..24]);
    let ip = Ipv6Addr::from(octets);
    Some(SocketAddr::new(ip.into(), port))
}

/// Reply sender callback invoked by [`TproxyUdpPacketConn::send_packet`].
pub type TproxyUdpReplyFn =
    Arc<dyn Fn(SocketAddr, SocketAddr, Bytes) -> std::io::Result<()> + Send + Sync>;

/// Per-client UDP `PacketConn` for Linux TProxy, spoofing original destination IP on replies.
pub struct TproxyUdpPacketConn {
    client_addr: SocketAddr,
    rx: Mutex<mpsc::Receiver<Packet>>,
    reply_fn: TproxyUdpReplyFn,
    closed: tokio::sync::Notify,
    is_closed: std::sync::atomic::AtomicBool,
}

impl TproxyUdpPacketConn {
    /// Creates a new TProxy UDP packet connection backed by `rx` and `reply_fn`.
    pub fn new(
        client_addr: SocketAddr,
        rx: mpsc::Receiver<Packet>,
        reply_fn: TproxyUdpReplyFn,
    ) -> Self {
        Self {
            client_addr,
            rx: Mutex::new(rx),
            reply_fn,
            closed: tokio::sync::Notify::new(),
            is_closed: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl PacketConn for TproxyUdpPacketConn {
    async fn recv_packet(&self) -> Result<Packet> {
        if self.is_closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(NebulaError::Closed("TProxy UDP session closed".into()));
        }
        let mut guard = self.rx.lock().await;
        if self.is_closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(NebulaError::Closed("TProxy UDP session closed".into()));
        }
        tokio::select! {
            _ = self.closed.notified() => Err(NebulaError::Closed("TProxy UDP session closed".into())),
            pkt = guard.recv() => pkt.ok_or_else(|| NebulaError::Closed("TProxy UDP session closed".into())),
        }
    }

    async fn send_packet(&self, packet: Packet) -> Result<()> {
        let orig_dst = packet
            .src
            .as_ref()
            .and_then(|s| s.as_ip().map(|ip| SocketAddr::new(ip, s.port)))
            .or_else(|| {
                packet
                    .dst
                    .as_ip()
                    .map(|ip| SocketAddr::new(ip, packet.dst.port))
            })
            .ok_or_else(|| NebulaError::Protocol("TProxy UDP reply missing source IP".into()))?;
        (self.reply_fn)(orig_dst, self.client_addr, packet.payload)?;
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.client_addr)
    }

    async fn close(&self) -> Result<()> {
        self.is_closed.store(true, std::sync::atomic::Ordering::Release);
        self.closed.notify_waiters();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
async fn run_tproxy_udp_loop(
    tag: String,
    sock: Arc<UdpSocket>,
    handler: Arc<dyn SessionHandler>,
    cancel: CancellationToken,
) {
    const MAX_TPROXY_UDP_SESSIONS: usize = 4096;
    let local_fallback = sock
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut sessions: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Packet>> = HashMap::new();
    let reply_cache: Arc<parking_lot::Mutex<lru::LruCache<SocketAddr, Arc<Socket>>>> =
        Arc::new(parking_lot::Mutex::new(lru::LruCache::new(
            std::num::NonZeroUsize::new(256).unwrap(),
        )));
    let mut buf = vec![0u8; 65535];
    let reply_fn: TproxyUdpReplyFn = Arc::new(move |orig_dst, client, payload| {
        send_transparent_udp_reply_cached(&reply_cache, orig_dst, client, &payload)
    });
    let mut sweep = tokio::time::interval(std::time::Duration::from_secs(10));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = sweep.tick() => {
                sessions.retain(|_, tx| !tx.is_closed());
                if sessions.capacity() > 1024 && sessions.len() * 4 < sessions.capacity() {
                    sessions.shrink_to(sessions.len().max(128));
                }
            }
            res = recv_from_with_orig_dst(&sock, local_fallback, &mut buf) => {
                let Ok((n, peer, orig_dst)) = res else {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                };
                let payload = Bytes::copy_from_slice(&buf[..n]);
                let pkt = Packet {
                    src: Some(TargetAddr::from_socket_addr(peer)),
                    dst: TargetAddr::from_socket_addr(orig_dst),
                    payload,
                };
                let key = (peer, orig_dst);
                if let Some(tx) = sessions.get(&key) {
                    match tx.try_send(pkt) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            sessions.remove(&key);
                            continue;
                        }
                    }
                }
                if sessions.len() >= MAX_TPROXY_UDP_SESSIONS {
                    sessions.retain(|_, tx| !tx.is_closed());
                    if sessions.len() >= MAX_TPROXY_UDP_SESSIONS {
                        continue;
                    }
                }
                let (in_tx, in_rx) = mpsc::channel(64);
                let pc = Box::new(TproxyUdpPacketConn::new(peer, in_rx, Arc::clone(&reply_fn)));
                let meta = SessionMetadata::new(
                    &tag,
                    "tproxy",
                    Network::Udp,
                    peer,
                    TargetAddr::from_socket_addr(orig_dst),
                );
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let _ = h.handle_udp(pc, meta).await;
                });
                let _ = in_tx.try_send(pkt);
                sessions.insert(key, in_tx);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn bind_transparent_udp(listen: SocketAddr) -> Result<UdpSocket> {
    use std::os::unix::io::AsRawFd;

    const IP_TRANSPARENT: libc::c_int = 19;
    const IPV6_TRANSPARENT: libc::c_int = 75;
    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;

    let domain = if listen.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    sock.set_nonblocking(true)?;

    let fd = sock.as_raw_fd();
    let val: libc::c_int = 1;
    let (level, trans_opt, orig_opt) = if listen.is_ipv4() {
        (libc::SOL_IP, IP_TRANSPARENT, IP_RECVORIGDSTADDR)
    } else {
        (libc::SOL_IPV6, IPV6_TRANSPARENT, IPV6_RECVORIGDSTADDR)
    };
    for opt in [trans_opt, orig_opt] {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(NebulaError::Io(std::io::Error::last_os_error()));
        }
    }

    sock.bind(&listen.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
async fn recv_from_with_orig_dst(
    sock: &UdpSocket,
    local_fallback: SocketAddr,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    use std::os::unix::io::AsRawFd;

    const IP_ORIGDSTADDR: libc::c_int = 20;
    const IPV6_ORIGDSTADDR: libc::c_int = 74;

    sock.async_io(Interest::READABLE, || {
        let fd = sock.as_raw_fd();
        let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 128];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut src_storage as *mut libc::sockaddr_storage).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();

        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let peer = sockaddr_storage_to_socket_addr(&src_storage).unwrap_or(local_fallback);
        let mut orig_dst = local_fallback;

        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let hdr = &*cmsg;
                let data_ptr = libc::CMSG_DATA(cmsg);
                let data_len = (hdr.cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let data = std::slice::from_raw_parts(data_ptr, data_len);
                if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == IP_ORIGDSTADDR {
                    if let Some(addr) = parse_orig_dst_v4(data) {
                        orig_dst = addr;
                    }
                } else if hdr.cmsg_level == libc::SOL_IPV6
                    && hdr.cmsg_type == IPV6_ORIGDSTADDR
                    && let Some(addr) = parse_orig_dst_v6(data)
                {
                    orig_dst = addr;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        Ok((n as usize, peer, orig_dst))
    })
    .await
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn sockaddr_storage_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            let addr =
                unsafe { &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let port = u16::from_be(addr.sin_port);
            Some(SocketAddr::new(ip.into(), port))
        }
        libc::AF_INET6 => {
            let addr = unsafe {
                &*(storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
            let port = u16::from_be(addr.sin6_port);
            Some(SocketAddr::new(ip.into(), port))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn send_transparent_udp_reply_cached(
    cache: &parking_lot::Mutex<lru::LruCache<SocketAddr, Arc<Socket>>>,
    orig_dst: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
) -> std::io::Result<()> {
    let sock = {
        let mut guard = cache.lock();
        guard.get(&orig_dst).map(Arc::clone)
    };
    let sock = match sock {
        Some(s) => s,
        None => {
            // Bind outside the mutex to avoid blocking concurrent UDP reply paths.
            let new_sock = Arc::new(bind_transparent_reply_socket(orig_dst)?);
            let mut guard = cache.lock();
            if let Some(existing) = guard.get(&orig_dst) {
                Arc::clone(existing)
            } else {
                guard.put(orig_dst, Arc::clone(&new_sock));
                new_sock
            }
        }
    };
    match sock.send_to(payload, &client.into()) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn bind_transparent_reply_socket(orig_dst: SocketAddr) -> std::io::Result<Socket> {
    use std::os::unix::io::AsRawFd;

    const IP_TRANSPARENT: libc::c_int = 19;
    const IPV6_TRANSPARENT: libc::c_int = 75;

    let domain = if orig_dst.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;

    let fd = sock.as_raw_fd();
    let val: libc::c_int = 1;
    let (level, optname) = if orig_dst.is_ipv4() {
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
        return Err(std::io::Error::last_os_error());
    }
    sock.bind(&orig_dst.into())?;
    Ok(sock)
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
