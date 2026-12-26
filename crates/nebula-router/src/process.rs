//! Pure-Rust Linux `/proc` process and UID resolver for local socket attribution.

use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use nebula_config::FindProcessMode;
use nebula_core::{Network, ProcessInfo};

/// Resolves the local OS process owning a socket matching `(network, src_addr)`.
///
/// Gracefully returns `None` when `mode` is [`FindProcessMode::Off`], on non-Linux platforms,
/// or when `/proc` permissions prevent inspecting the socket owner.
pub fn lookup_process(
    network: Network,
    src_addr: SocketAddr,
    mode: FindProcessMode,
) -> Option<ProcessInfo> {
    if matches!(mode, FindProcessMode::Off) {
        return None;
    }

    #[cfg(target_os = "linux")]
    {
        lookup_process_linux(network, src_addr)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (network, src_addr);
        None
    }
}

#[cfg(target_os = "linux")]
fn lookup_process_linux(network: Network, src_addr: SocketAddr) -> Option<ProcessInfo> {
    let tables: &[&str] = match (network, src_addr.ip()) {
        (Network::Tcp, IpAddr::V4(_)) => &["/proc/net/tcp", "/proc/net/tcp6"],
        (Network::Tcp, IpAddr::V6(_)) => &["/proc/net/tcp6"],
        (Network::Udp, IpAddr::V4(_)) => &["/proc/net/udp", "/proc/net/udp6"],
        (Network::Udp, IpAddr::V6(_)) => &["/proc/net/udp6"],
    };

    let (inode, uid) = find_socket_inode_and_uid(tables, src_addr)?;
    let (pid, name, path) = find_process_by_inode(inode, uid).unwrap_or((None, None, None));

    Some(ProcessInfo {
        pid,
        uid: Some(uid),
        name,
        path,
    })
}

#[cfg(target_os = "linux")]
fn find_socket_inode_and_uid(tables: &[&str], target: SocketAddr) -> Option<(u64, u32)> {
    for table in tables {
        let Ok(content) = std::fs::read_to_string(table) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let Some(local_raw) = cols.nth(1) else {
                continue;
            };
            let Some(local) = parse_proc_addr(local_raw) else {
                continue;
            };
            if !addr_matches(local, target) {
                continue;
            }
            let Some(uid_raw) = cols.nth(5) else {
                continue;
            };
            let Ok(uid) = uid_raw.parse::<u32>() else {
                continue;
            };
            let Some(inode_raw) = cols.nth(1) else {
                continue;
            };
            let Ok(inode) = inode_raw.parse::<u64>() else {
                continue;
            };
            if inode > 0 {
                return Some((inode, uid));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn addr_matches(proc_addr: SocketAddr, target: SocketAddr) -> bool {
    if proc_addr.port() != target.port() {
        return false;
    }
    match (proc_addr.ip(), target.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b || a.is_unspecified(),
        (IpAddr::V6(a), IpAddr::V6(b)) => a == b || a.is_unspecified(),
        (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b) || a.is_unspecified(),
        (IpAddr::V4(_), IpAddr::V6(_)) => false,
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_addr(raw: &str) -> Option<SocketAddr> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = match ip_hex.len() {
        8 => {
            let word = u32::from_str_radix(ip_hex, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()))
        }
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let chunk = &ip_hex[i * 8..(i + 1) * 8];
                let word = u32::from_str_radix(chunk, 16).ok()?;
                bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(target_os = "linux")]
fn find_process_by_inode(
    inode: u64,
    uid: u32,
) -> Option<(Option<u32>, Option<String>, Option<String>)> {
    use std::os::unix::fs::MetadataExt;
    let needle = format!("socket:[{inode}]");
    let needle_os = std::ffi::OsStr::new(&needle);
    let entries = std::fs::read_dir("/proc").ok()?;

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if let Ok(meta) = entry.metadata()
            && meta.uid() != uid
        {
            continue;
        }
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            if link.as_os_str() == needle_os {
                let proc_dir = PathBuf::from(format!("/proc/{pid}"));
                let name = std::fs::read_to_string(proc_dir.join("comm"))
                    .ok()
                    .map(|s| s.trim().to_string());
                let path = std::fs::read_link(proc_dir.join("exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                return Some((Some(pid), name, path));
            }
        }
    }
    None
}
