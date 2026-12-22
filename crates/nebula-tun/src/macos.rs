//! macOS `utun` (`PF_SYSTEM` / `SYSPROTO_CONTROL`) virtual interface backend and
//! cross-platform 4-byte address-family framing / `ifconfig` + `route` command helpers.

use ipnet::{Ipv4Net, Ipv6Net};

const UTUN_AF_INET: u32 = 2;
const UTUN_AF_INET6: u32 = 30;

/// Prepends the macOS `utun` 4-byte big-endian address family header (`AF_INET=2`, `AF_INET6=30`).
pub fn encode_utun_packet(ip_pkt: &[u8]) -> Option<Vec<u8>> {
    if ip_pkt.is_empty() {
        return None;
    }
    let family = match ip_pkt[0] >> 4 {
        4 => UTUN_AF_INET,
        6 => UTUN_AF_INET6,
        _ => return None,
    };
    let mut frame = Vec::with_capacity(4 + ip_pkt.len());
    frame.extend_from_slice(&family.to_be_bytes());
    frame.extend_from_slice(ip_pkt);
    Some(frame)
}

/// Validates and strips the macOS `utun` 4-byte address family header, returning the raw IP packet.
pub fn decode_utun_packet(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 5 {
        return None;
    }
    let family = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let ip = &frame[4..];
    match (family, ip[0] >> 4) {
        (UTUN_AF_INET, 4) | (UTUN_AF_INET6, 6) => Some(ip),
        _ => None,
    }
}

/// Generates macOS `ifconfig` / `route` commands to configure a `utun` interface.
pub fn macos_configure_commands(
    name: &str,
    ipv4_cidr: Ipv4Net,
    ipv6_cidr: Option<Ipv6Net>,
    mtu: u16,
    auto_route: bool,
    strict_route: bool,
) -> Vec<Vec<String>> {
    let ip4 = ipv4_cidr.addr().to_string();
    let mut cmds = vec![vec![
        "ifconfig".into(),
        name.into(),
        "inet".into(),
        ip4.clone(),
        ip4,
        "mtu".into(),
        mtu.to_string(),
        "up".into(),
    ]];
    if let Some(v6) = ipv6_cidr {
        cmds.push(vec![
            "ifconfig".into(),
            name.into(),
            "inet6".into(),
            v6.addr().to_string(),
            "prefixlen".into(),
            v6.prefix_len().to_string(),
        ]);
    }
    if auto_route {
        if strict_route {
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                cmds.push(vec![
                    "route".into(),
                    "-n".into(),
                    "add".into(),
                    "-net".into(),
                    prefix.into(),
                    "-interface".into(),
                    name.into(),
                ]);
            }
            if ipv6_cidr.is_some() {
                for prefix in ["::/1", "8000::/1"] {
                    cmds.push(vec![
                        "route".into(),
                        "-n".into(),
                        "add".into(),
                        "-inet6".into(),
                        "-net".into(),
                        prefix.into(),
                        "-interface".into(),
                        name.into(),
                    ]);
                }
            }
        } else {
            cmds.push(vec![
                "route".into(),
                "-n".into(),
                "add".into(),
                "default".into(),
                "-interface".into(),
                name.into(),
            ]);
            if ipv6_cidr.is_some() {
                cmds.push(vec![
                    "route".into(),
                    "-n".into(),
                    "add".into(),
                    "-inet6".into(),
                    "default".into(),
                    "-interface".into(),
                    name.into(),
                ]);
            }
        }
    }
    cmds
}

/// Generates macOS `route delete` commands tearing down routes installed by [`macos_configure_commands`].
pub fn macos_teardown_commands(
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
                    "route".into(),
                    "-n".into(),
                    "delete".into(),
                    "-net".into(),
                    prefix.into(),
                    "-interface".into(),
                    name.into(),
                ]);
            }
            if ipv6_cidr.is_some() {
                for prefix in ["::/1", "8000::/1"] {
                    cmds.push(vec![
                        "route".into(),
                        "-n".into(),
                        "delete".into(),
                        "-inet6".into(),
                        "-net".into(),
                        prefix.into(),
                        "-interface".into(),
                        name.into(),
                    ]);
                }
            }
        } else {
            cmds.push(vec![
                "route".into(),
                "-n".into(),
                "delete".into(),
                "default".into(),
                "-interface".into(),
                name.into(),
            ]);
            if ipv6_cidr.is_some() {
                cmds.push(vec![
                    "route".into(),
                    "-n".into(),
                    "delete".into(),
                    "-inet6".into(),
                    "default".into(),
                    "-interface".into(),
                    name.into(),
                ]);
            }
        }
    }
    cmds
}

/// Native macOS `utun` device implementing [`crate::device::PacketTransport`].
#[cfg(target_os = "macos")]
pub struct MacosUtunDevice {
    name: String,
    inner: tokio::io::unix::AsyncFd<std::fs::File>,
}

#[cfg(target_os = "macos")]
impl MacosUtunDevice {
    /// Opens a macOS kernel `utun` control socket (`com.apple.net.utun_control`).
    #[allow(unsafe_code)]
    pub fn open(requested_name: &str) -> nebula_core::Result<Self> {
        use std::os::unix::io::FromRawFd;

        use nebula_core::NebulaError;

        const PF_SYSTEM: libc::c_int = 32;
        const SYSPROTO_CONTROL: libc::c_int = 2;
        const AF_SYS_CONTROL: u16 = 2;
        const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
        const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

        #[repr(C)]
        struct CtlInfo {
            ctl_id: u32,
            ctl_name: [u8; 96],
        }
        #[repr(C)]
        struct SockAddrCtl {
            sc_len: u8,
            sc_family: u8,
            ss_sysaddr: u16,
            sc_id: u32,
            sc_unit: u32,
            sc_reserved: [u32; 5],
        }

        let unit: u32 = requested_name
            .strip_prefix("utun")
            .and_then(|s| s.parse::<u32>().ok())
            .map(|n| n + 1)
            .unwrap_or(0);

        let fd = unsafe { libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if fd < 0 {
            return Err(NebulaError::Io(std::io::Error::last_os_error()));
        }

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0u8; 96],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

        let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(NebulaError::Io(err));
        }

        let addr = SockAddrCtl {
            sc_len: std::mem::size_of::<SockAddrCtl>() as u8,
            sc_family: PF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit: unit,
            sc_reserved: [0u32; 5],
        };
        let rc_conn = unsafe {
            libc::connect(
                fd,
                (&addr as *const SockAddrCtl).cast(),
                std::mem::size_of::<SockAddrCtl>() as libc::socklen_t,
            )
        };
        if rc_conn < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(NebulaError::Io(err));
        }

        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }

        let name = if requested_name.starts_with("utun") {
            requested_name.to_string()
        } else {
            format!("utun{}", unit.saturating_sub(1))
        };
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        #[allow(deprecated)]
        let inner = tokio::io::unix::AsyncFd::new(file)?;
        Ok(Self { name, inner })
    }

    /// Returns the active `utun` interface name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(target_os = "macos")]
#[async_trait::async_trait]
impl crate::device::PacketTransport for MacosUtunDevice {
    async fn recv_packet(&self) -> nebula_core::Result<Vec<u8>> {
        use std::io::Read;
        let mut buf = vec![0u8; 65539];
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| inner.get_ref().read(&mut buf)) {
                Ok(Ok(n)) => {
                    if let Some(ip) = decode_utun_packet(&buf[..n]) {
                        return Ok(ip.to_vec());
                    }
                }
                Ok(Err(e)) => return Err(nebula_core::NebulaError::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }

    async fn send_packet(&self, pkt: &[u8]) -> nebula_core::Result<()> {
        use std::io::Write;
        let Some(frame) = encode_utun_packet(pkt) else {
            return Ok(());
        };
        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| inner.get_ref().write_all(&frame)) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => return Err(nebula_core::NebulaError::Io(e)),
                Err(_would_block) => continue,
            }
        }
    }
}
