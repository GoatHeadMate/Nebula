//! Packet transport abstraction, Linux `/dev/net/tun` device, and in-memory test transport.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use ipnet::{Ipv4Net, Ipv6Net};
use nebula_core::{NebulaError, Result};
use tokio::sync::{Mutex, mpsc};

/// Bidirectional raw L3 IP packet transport.
#[async_trait]
pub trait PacketTransport: Send + Sync {
    /// Reads the next raw IPv4 or IPv6 packet from the TUN interface.
    async fn recv_packet(&self) -> Result<Vec<u8>>;
    /// Writes a raw IPv4 or IPv6 packet to the TUN interface.
    async fn send_packet(&self, pkt: &[u8]) -> Result<()>;

    /// Non-blocking attempt to receive a queued packet, when supported.
    fn try_recv_packet(&self) -> Option<Vec<u8>> {
        None
    }

    /// Awaits at least one packet and opportunistically drains up to `max` ready packets.
    async fn recv_packets(&self, batch: &mut Vec<Vec<u8>>, max: usize) -> Result<usize> {
        if max == 0 {
            return Ok(0);
        }
        batch.push(self.recv_packet().await?);
        Ok(1)
    }

    /// Whether the receive path can refill packet buffers returned by the stack.
    fn reuses_rx_buffers(&self) -> bool {
        false
    }

    /// Like recv_packets, with spare buffers from previously consumed packets.
    /// Called only when the transport opts in via reuses_rx_buffers.
    async fn recv_packets_reusing(
        &self,
        batch: &mut Vec<Vec<u8>>,
        max: usize,
        _spares: &mut Vec<Vec<u8>>,
    ) -> Result<usize> {
        self.recv_packets(batch, max).await
    }

    /// Sends an owned packet buffer, returning it for pooling when the transport copied it out.
    async fn send_packet_owned(&self, pkt: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.send_packet(&pkt).await?;
        Ok(Some(pkt))
    }
}

/// Paired in-memory IP packet transport enabling unprivileged WSL2 integration tests.
pub struct ChannelTunTransport {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl ChannelTunTransport {
    /// Creates a connected pair of bidirectional packet transports.
    pub fn pair(capacity: usize) -> (Arc<Self>, Arc<Self>) {
        let (a_tx, a_rx) = mpsc::channel(capacity.max(64));
        let (b_tx, b_rx) = mpsc::channel(capacity.max(64));
        (
            Arc::new(Self {
                tx: a_tx,
                rx: Mutex::new(b_rx),
            }),
            Arc::new(Self {
                tx: b_tx,
                rx: Mutex::new(a_rx),
            }),
        )
    }
}

#[async_trait]
impl PacketTransport for ChannelTunTransport {
    async fn recv_packet(&self) -> Result<Vec<u8>> {
        self.rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| NebulaError::Closed("channel TUN closed".into()))
    }

    async fn send_packet(&self, pkt: &[u8]) -> Result<()> {
        self.tx
            .send(pkt.to_vec())
            .await
            .map_err(|_| NebulaError::Closed("channel TUN send closed".into()))
    }

    fn try_recv_packet(&self) -> Option<Vec<u8>> {
        self.rx.try_lock().ok()?.try_recv().ok()
    }

    async fn recv_packets(&self, batch: &mut Vec<Vec<u8>>, max: usize) -> Result<usize> {
        if max == 0 {
            return Ok(0);
        }
        let mut rx = self.rx.lock().await;
        let first = rx
            .recv()
            .await
            .ok_or_else(|| NebulaError::Closed("channel TUN closed".into()))?;
        batch.push(first);
        let mut count = 1;
        while count < max {
            match rx.try_recv() {
                Ok(pkt) => {
                    batch.push(pkt);
                    count += 1;
                }
                Err(_) => break,
            }
        }
        Ok(count)
    }

    async fn send_packet_owned(&self, pkt: Vec<u8>) -> Result<Option<Vec<u8>>> {
        self.tx
            .send(pkt)
            .await
            .map_err(|_| NebulaError::Closed("channel TUN send closed".into()))?;
        Ok(None)
    }
}

/// Generates `ip` shell commands to configure the Linux TUN address, MTU, and optional routes.
///
/// When `auto_route` and `strict_route` are both true, split default routes
/// (`0.0.0.0/1` + `128.0.0.0/1`, and `::/1` + `8000::/1` if IPv6 is configured)
/// are installed so traffic captures cleanly ahead of the system default route.
pub fn configure_interface_commands(
    name: &str,
    ipv4_cidr: Ipv4Net,
    ipv6_cidr: Option<Ipv6Net>,
    mtu: u16,
    auto_route: bool,
    strict_route: bool,
) -> Vec<Vec<String>> {
    let mut cmds = vec![
        vec![
            "ip".into(),
            "addr".into(),
            "add".into(),
            ipv4_cidr.to_string(),
            "dev".into(),
            name.into(),
        ],
        vec![
            "ip".into(),
            "link".into(),
            "set".into(),
            "dev".into(),
            name.into(),
            "mtu".into(),
            mtu.to_string(),
            "up".into(),
        ],
    ];
    if let Some(v6) = ipv6_cidr {
        cmds.insert(
            1,
            vec![
                "ip".into(),
                "-6".into(),
                "addr".into(),
                "add".into(),
                v6.to_string(),
                "dev".into(),
                name.into(),
            ],
        );
    }
    if auto_route {
        if strict_route {
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                cmds.push(vec![
                    "ip".into(),
                    "route".into(),
                    "replace".into(),
                    prefix.into(),
                    "dev".into(),
                    name.into(),
                    "metric".into(),
                    "1".into(),
                ]);
            }
            if ipv6_cidr.is_some() {
                for prefix in ["::/1", "8000::/1"] {
                    cmds.push(vec![
                        "ip".into(),
                        "-6".into(),
                        "route".into(),
                        "replace".into(),
                        prefix.into(),
                        "dev".into(),
                        name.into(),
                        "metric".into(),
                        "1".into(),
                    ]);
                }
            }
        } else {
            cmds.push(vec![
                "ip".into(),
                "route".into(),
                "replace".into(),
                "default".into(),
                "dev".into(),
                name.into(),
                "metric".into(),
                "1".into(),
            ]);
            if ipv6_cidr.is_some() {
                cmds.push(vec![
                    "ip".into(),
                    "-6".into(),
                    "route".into(),
                    "replace".into(),
                    "default".into(),
                    "dev".into(),
                    name.into(),
                    "metric".into(),
                    "1".into(),
                ]);
            }
        }
    }
    cmds
}

/// Generates best-effort `ip route del` commands to tear down routes installed by [`configure_interface_commands`].
pub fn teardown_interface_commands(
    name: &str,
    ipv6_cidr: Option<Ipv6Net>,
    auto_route: bool,
    strict_route: bool,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if auto_route {
        if strict_route {
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                cmds.push(vec![
                    "ip".into(),
                    "route".into(),
                    "del".into(),
                    prefix.into(),
                    "dev".into(),
                    name.into(),
                ]);
            }
            if ipv6_cidr.is_some() {
                for prefix in ["::/1", "8000::/1"] {
                    cmds.push(vec![
                        "ip".into(),
                        "-6".into(),
                        "route".into(),
                        "del".into(),
                        prefix.into(),
                        "dev".into(),
                        name.into(),
                    ]);
                }
            }
        } else {
            cmds.push(vec![
                "ip".into(),
                "route".into(),
                "del".into(),
                "default".into(),
                "dev".into(),
                name.into(),
            ]);
            if ipv6_cidr.is_some() {
                cmds.push(vec![
                    "ip".into(),
                    "-6".into(),
                    "route".into(),
                    "del".into(),
                    "default".into(),
                    "dev".into(),
                    name.into(),
                ]);
            }
        }
    }
    cmds
}

/// Extracts the destination IP address from a raw IPv4/IPv6 packet header, if valid.
pub fn peek_packet_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Linux `/dev/net/tun` interface wrapper backed by `tokio::io::unix::AsyncFd`.
#[cfg(target_os = "linux")]
pub struct LinuxTunDevice {
    name: String,
    inner: tokio::io::unix::AsyncFd<std::fs::File>,
    rx_scratch: std::sync::Mutex<Vec<u8>>,
}

#[cfg(target_os = "linux")]
impl LinuxTunDevice {
    /// Opens and configures a persistent-less L3 TUN device (`IFF_TUN | IFF_NO_PI`).
    #[allow(unsafe_code)]
    pub fn open(name: &str) -> Result<Self> {
        use std::os::unix::io::AsRawFd;

        const IFF_TUN: libc::c_short = 0x0001;
        const IFF_NO_PI: libc::c_short = 0x1000;
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

        #[repr(C)]
        struct IfReq {
            ifr_name: [u8; libc::IFNAMSIZ],
            ifr_flags: libc::c_short,
            _pad: [u8; 22],
        }

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(NebulaError::Io)?;

        let mut req = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(libc::IFNAMSIZ - 1);
        req.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);

        let fd = file.as_raw_fd();
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut req) };
        if rc < 0 {
            return Err(NebulaError::Io(std::io::Error::last_os_error()));
        }

        // Enable non-blocking mode for AsyncFd polling.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(NebulaError::Io(std::io::Error::last_os_error()));
        }
        let rc2 = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        if rc2 < 0 {
            return Err(NebulaError::Io(std::io::Error::last_os_error()));
        }

        let actual_len = req
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(libc::IFNAMSIZ);
        let actual_name = String::from_utf8_lossy(&req.ifr_name[..actual_len]).to_string();

        #[allow(deprecated)]
        let async_fd = tokio::io::unix::AsyncFd::new(file)?;
        Ok(Self {
            name: actual_name,
            inner: async_fd,
            rx_scratch: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Returns the assigned kernel interface name (e.g., `nebula0`).
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(target_os = "linux")]
#[async_trait]
impl PacketTransport for LinuxTunDevice {
    async fn recv_packet(&self) -> Result<Vec<u8>> {
        use std::io::Read;
        let mut buf = vec![0u8; 65535];
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read(&mut buf)) {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => return Err(NebulaError::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }

    async fn send_packet(&self, pkt: &[u8]) -> Result<()> {
        use std::io::Write;
        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| inner.get_ref().write_all(pkt)) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => return Err(NebulaError::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }

    async fn recv_packets(&self, batch: &mut Vec<Vec<u8>>, max: usize) -> Result<usize> {
        use std::io::Read;
        if max == 0 {
            return Ok(0);
        }
        let mut count = 0usize;
        loop {
            let mut guard = self.inner.readable().await?;
            let mut scratch = self.rx_scratch.lock().unwrap_or_else(|e| e.into_inner());
            if scratch.len() < 65535 {
                scratch.resize(65535, 0);
            }
            loop {
                match guard.try_io(|inner| inner.get_ref().read(&mut scratch)) {
                    Ok(Ok(n)) => {
                        batch.push(scratch[..n].to_vec());
                        count += 1;
                        if count >= max {
                            return Ok(count);
                        }
                    }
                    Ok(Err(e)) => {
                        return if count > 0 {
                            Ok(count)
                        } else {
                            Err(NebulaError::Io(e))
                        };
                    }
                    Err(_would_block) => {
                        if count > 0 {
                            return Ok(count);
                        }
                        break;
                    }
                }
            }
        }
    }
}
