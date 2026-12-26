//! Cross-platform TUN virtual network interface inbound (Linux `/dev/net/tun`,
//! macOS `utun`, Windows `Wintun`) and userspace `smoltcp` `any_ip` stack.

#![deny(unsafe_code)]

pub mod device;
pub mod macos;
pub mod stack;
pub mod windows;

use std::sync::Arc;

use async_trait::async_trait;
use ipnet::{Ipv4Net, Ipv6Net};
use nebula_core::{Inbound, Result};
use nebula_inbound::SessionHandler;
use tokio_util::sync::CancellationToken;
use tracing::info;

#[cfg(target_os = "linux")]
pub use device::LinuxTunDevice;
pub use device::{
    ChannelTunTransport, PacketTransport, configure_interface_commands, peek_packet_dst_ip,
    teardown_interface_commands,
};
#[cfg(target_os = "macos")]
pub use macos::MacosUtunDevice;
pub use macos::{
    decode_utun_packet, encode_utun_packet, macos_configure_commands, macos_teardown_commands,
};
pub use stack::{
    TunBufferProfile, TunStackConfig, TunStackMetrics, run_tun_stack, run_tun_stack_with_config,
};
#[cfg(target_os = "windows")]
pub use windows::WindowsWintunDevice;
pub use windows::{windows_configure_commands, windows_teardown_commands};

/// Linux TUN virtual device inbound implementing [`nebula_core::Inbound`].
pub struct TunInbound {
    tag: String,
    interface_name: String,
    ipv4_cidr: Ipv4Net,
    ipv6_cidr: Option<Ipv6Net>,
    mtu: u16,
    auto_route: bool,
    strict_route: bool,
    handler: Arc<dyn SessionHandler>,
}

impl TunInbound {
    /// Creates a new TUN inbound.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        interface_name: String,
        ipv4_cidr: Ipv4Net,
        ipv6_cidr: Option<Ipv6Net>,
        mtu: u16,
        auto_route: bool,
        strict_route: bool,
        handler: Arc<dyn SessionHandler>,
    ) -> Self {
        Self {
            tag,
            interface_name,
            ipv4_cidr,
            ipv6_cidr,
            mtu,
            auto_route,
            strict_route,
            handler,
        }
    }

    /// Returns the shell commands required to bring up the TUN interface and routes.
    pub fn setup_commands(&self) -> Vec<Vec<String>> {
        #[cfg(target_os = "macos")]
        {
            macos_configure_commands(
                &self.interface_name,
                self.ipv4_cidr,
                self.ipv6_cidr,
                self.mtu,
                self.auto_route,
                self.strict_route,
            )
        }
        #[cfg(target_os = "windows")]
        {
            windows_configure_commands(
                &self.interface_name,
                self.ipv4_cidr,
                self.ipv6_cidr,
                self.mtu,
                self.auto_route,
                self.strict_route,
            )
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            configure_interface_commands(
                &self.interface_name,
                self.ipv4_cidr,
                self.ipv6_cidr,
                self.mtu,
                self.auto_route,
                self.strict_route,
            )
        }
    }

    /// Returns the best-effort shell commands to remove routes installed by [`Self::setup_commands`].
    pub fn teardown_commands(&self) -> Vec<Vec<String>> {
        #[cfg(target_os = "macos")]
        {
            macos_teardown_commands(
                &self.interface_name,
                self.ipv6_cidr,
                self.auto_route,
                self.strict_route,
            )
        }
        #[cfg(target_os = "windows")]
        {
            windows_teardown_commands(
                &self.interface_name,
                self.ipv6_cidr,
                self.auto_route,
                self.strict_route,
            )
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            teardown_interface_commands(
                &self.interface_name,
                self.ipv6_cidr,
                self.auto_route,
                self.strict_route,
            )
        }
    }
}

#[async_trait]
impl Inbound for TunInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "tun"
    }

    async fn start(&self, cancel: CancellationToken) -> Result<()> {
        #[cfg(target_os = "linux")]
        let dev: Arc<dyn PacketTransport> = {
            let d = Arc::new(LinuxTunDevice::open(&self.interface_name)?);
            info!(iface = %d.name(), mtu = self.mtu, "opened Linux TUN device");
            d
        };
        #[cfg(target_os = "macos")]
        let dev: Arc<dyn PacketTransport> = {
            let d = Arc::new(MacosUtunDevice::open(&self.interface_name)?);
            info!(iface = %d.name(), mtu = self.mtu, "opened macOS utun device");
            d
        };
        #[cfg(target_os = "windows")]
        let dev: Arc<dyn PacketTransport> = {
            let d = Arc::new(WindowsWintunDevice::open(&self.interface_name)?);
            info!(iface = %d.name(), mtu = self.mtu, "opened Windows Wintun adapter");
            d
        };
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            if self.auto_route {
                for cmd in self.setup_commands() {
                    if let Some((bin, args)) = cmd.split_first() {
                        let _ = tokio::process::Command::new(bin).args(args).status().await;
                    }
                }
            }
            let res = run_tun_stack(
                self.tag.clone(),
                dev,
                self.mtu,
                Arc::clone(&self.handler),
                cancel,
            )
            .await;
            if self.auto_route {
                for cmd in self.teardown_commands() {
                    if let Some((bin, args)) = cmd.split_first() {
                        let _ = std::process::Command::new(bin).args(args).status();
                    }
                }
            }
            res
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = cancel;
            Err(nebula_core::NebulaError::Unsupported(
                "TUN device is unsupported on this OS".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use nebula_core::{PacketConn, ProxyStream, SessionMetadata};
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
    use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
    use smoltcp::socket::tcp as smol_tcp;
    use smoltcp::socket::udp as smol_udp;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    struct TestDev {
        rx: VecDeque<Vec<u8>>,
        tx: VecDeque<Vec<u8>>,
    }
    struct R(Vec<u8>);
    impl RxToken for R {
        fn consume<O, F: FnOnce(&[u8]) -> O>(self, f: F) -> O {
            f(&self.0)
        }
    }
    struct T<'a>(&'a mut VecDeque<Vec<u8>>);
    impl<'a> TxToken for T<'a> {
        fn consume<O, F: FnOnce(&mut [u8]) -> O>(self, len: usize, f: F) -> O {
            let mut b = vec![0u8; len];
            let o = f(&mut b);
            self.0.push_back(b);
            o
        }
    }
    impl Device for TestDev {
        type RxToken<'a> = R;
        type TxToken<'a> = T<'a>;
        fn receive(&mut self, _: SmolInstant) -> Option<(R, T<'_>)> {
            Some((R(self.rx.pop_front()?), T(&mut self.tx)))
        }
        fn transmit(&mut self, _: SmolInstant) -> Option<T<'_>> {
            Some(T(&mut self.tx))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut c = DeviceCapabilities::default();
            c.medium = Medium::Ip;
            c.max_transmission_unit = 1500;
            c
        }
    }

    struct EchoHandler;
    #[async_trait]
    impl SessionHandler for EchoHandler {
        async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
            let mut buf = [0u8; 256];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                s.write_all(&buf[..n]).await?;
            }
            Ok(())
        }
        async fn handle_udp(&self, c: Box<dyn PacketConn>, _meta: SessionMetadata) -> Result<()> {
            while let Ok(mut pkt) = c.recv_packet().await {
                pkt.src = Some(pkt.dst.clone());
                c.send_packet(pkt).await?;
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn tun_stack_any_ip_tcp_and_udp_echo() {
        let (stack_dev, client_dev) = ChannelTunTransport::pair(128);
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let srv = tokio::spawn(run_tun_stack(
            "tun-test".into(),
            stack_dev,
            1500,
            Arc::new(EchoHandler),
            c2,
        ));

        // Client smoltcp stack sending raw IPv4 TCP + UDP to arbitrary external IPs!
        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
            smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        tcp.connect(
            iface.context(),
            (IpAddress::v4(93, 184, 216, 34), 443),
            50000,
        )
        .unwrap();
        let th = sockets.add(tcp);

        let mut udp = smol_udp::Socket::new(
            smol_udp::PacketBuffer::new(vec![smol_udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
            smol_udp::PacketBuffer::new(vec![smol_udp::PacketMetadata::EMPTY; 4], vec![0u8; 2048]),
        );
        udp.bind(50001).unwrap();
        let uh = sockets.add(udp);

        let mut tcp_sent = false;
        let mut tcp_got = Vec::new();
        let mut udp_sent = false;
        let mut udp_got = Vec::new();

        for _ in 0..200 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let ts = sockets.get_mut::<smol_tcp::Socket>(th);
            if ts.can_send() && !tcp_sent {
                let _ = ts.send_slice(b"tun-tcp-any-ip");
                tcp_sent = true;
            }
            if ts.can_recv() {
                let mut b = [0u8; 64];
                if let Ok(n) = ts.recv_slice(&mut b) {
                    tcp_got.extend_from_slice(&b[..n]);
                }
            }
            let us = sockets.get_mut::<smol_udp::Socket>(uh);
            if !udp_sent {
                let _ = us.send_slice(b"tun-udp-any-ip", (IpAddress::v4(198, 18, 0, 5), 53));
                udp_sent = true;
            }
            if let Ok((data, _)) = us.recv() {
                udp_got.extend_from_slice(data);
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);

            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(5), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }

            if tcp_got == b"tun-tcp-any-ip" && udp_got == b"tun-udp-any-ip" {
                break;
            }
        }

        cancel.cancel();
        let _ = srv.await;
        assert_eq!(tcp_got, b"tun-tcp-any-ip");
        assert_eq!(udp_got, b"tun-udp-any-ip");
    }

    #[test]
    fn tun_strict_route_and_teardown_commands() {
        let up = configure_interface_commands(
            "nebula0",
            "198.19.0.1/30".parse().unwrap(),
            Some("fd00::1/126".parse().unwrap()),
            1500,
            true,
            true,
        );
        let flat: Vec<String> = up.iter().map(|c| c.join(" ")).collect();
        assert!(flat.iter().any(|s| s.contains("0.0.0.0/1")));
        assert!(flat.iter().any(|s| s.contains("128.0.0.0/1")));
        assert!(flat.iter().any(|s| s.contains("::/1")));
        assert!(flat.iter().any(|s| s.contains("8000::/1")));

        let down = teardown_interface_commands(
            "nebula0",
            Some("fd00::1/126".parse().unwrap()),
            true,
            true,
        );
        let flat_down: Vec<String> = down.iter().map(|c| c.join(" ")).collect();
        assert!(flat_down.iter().any(|s| s.contains("del 0.0.0.0/1")));
        assert!(flat_down.iter().any(|s| s.contains("del 8000::/1")));
    }

    #[tokio::test]
    async fn tun_stack_large_tcp_stream_backpressure() {
        let (stack_dev, client_dev) = ChannelTunTransport::pair(64);
        let cancel = CancellationToken::new();
        let c2 = cancel.clone();
        let srv = tokio::spawn(run_tun_stack(
            "tun-big".into(),
            stack_dev,
            1500,
            Arc::new(EchoHandler),
            c2,
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 65535]),
            smol_tcp::SocketBuffer::new(vec![0u8; 65535]),
        );
        tcp.connect(
            iface.context(),
            (IpAddress::v4(93, 184, 216, 34), 80),
            50010,
        )
        .unwrap();
        let th = sockets.add(tcp);

        let payload: Vec<u8> = (0..128 * 1024usize).map(|i| (i % 251) as u8).collect();
        let mut sent = 0usize;
        let mut got = Vec::with_capacity(payload.len());

        for _ in 0..2000 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let ts = sockets.get_mut::<smol_tcp::Socket>(th);
            if ts.can_send() && sent < payload.len() {
                if let Ok(n) = ts.send_slice(&payload[sent..]) {
                    sent += n;
                }
            }
            if ts.can_recv() {
                let mut tmp = [0u8; 4096];
                if let Ok(n) = ts.recv_slice(&mut tmp) {
                    got.extend_from_slice(&tmp[..n]);
                }
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if got.len() == payload.len() {
                break;
            }
        }

        cancel.cancel();
        let _ = srv.await;
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);
    }

    #[test]
    fn macos_utun_framing_and_cross_platform_commands() {
        let v4_pkt = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1,
        ];
        let enc_v4 = encode_utun_packet(&v4_pkt).unwrap();
        assert_eq!(&enc_v4[..4], &[0, 0, 0, 2]);
        assert_eq!(decode_utun_packet(&enc_v4), Some(v4_pkt.as_slice()));

        let v6_pkt = [0x60u8, 0, 0, 0, 0, 0, 6, 64];
        let enc_v6 = encode_utun_packet(&v6_pkt).unwrap();
        assert_eq!(&enc_v6[..4], &[0, 0, 0, 30]);
        assert_eq!(decode_utun_packet(&enc_v6), Some(v6_pkt.as_slice()));
        assert!(decode_utun_packet(&[0, 0, 0, 99, 0x45]).is_none());

        let mac_up = macos_configure_commands(
            "utun9",
            "198.19.0.1/30".parse().unwrap(),
            Some("fd00::1/126".parse().unwrap()),
            1500,
            true,
            true,
        );
        assert!(mac_up.iter().any(|c| c[0] == "ifconfig" && c[1] == "utun9"));
        assert!(mac_up.iter().any(|c| c.contains(&"0.0.0.0/1".to_string())));
        let mac_down =
            macos_teardown_commands("utun9", Some("fd00::1/126".parse().unwrap()), true, true);
        assert!(mac_down.iter().any(|c| c.contains(&"delete".to_string())));

        let win_up = windows_configure_commands(
            "NebulaTun",
            "198.19.0.1/30".parse().unwrap(),
            Some("fd00::1/126".parse().unwrap()),
            1500,
            true,
            true,
        );
        assert!(win_up.iter().any(|c| c[0] == "netsh"));
        assert!(win_up.iter().any(|c| c.contains(&"128.0.0.0".to_string())));
        let win_down = windows_teardown_commands(
            "NebulaTun",
            Some("fd00::1/126".parse().unwrap()),
            true,
            true,
        );
        assert!(win_down.iter().any(|c| c.contains(&"delete".to_string())));
    }

    #[tokio::test]
    async fn tun_stack_tcp_half_close_propagates_fin() {
        struct HalfCloseHandler;
        #[async_trait]
        impl SessionHandler for HalfCloseHandler {
            async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                let mut req = Vec::new();
                s.read_to_end(&mut req).await?;
                assert_eq!(req, b"half-req");
                s.write_all(b"half-resp").await?;
                s.shutdown().await?;
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        let (stack_dev, client_dev) = ChannelTunTransport::pair(128);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack(
            "tun-fin".into(),
            stack_dev,
            1500,
            Arc::new(HalfCloseHandler),
            cancel.clone(),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
            smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        tcp.connect(
            iface.context(),
            (IpAddress::v4(93, 184, 216, 34), 80),
            50100,
        )
        .unwrap();
        let th = sockets.add(tcp);

        let mut sent_and_closed = false;
        let mut got = Vec::new();
        let mut saw_remote_eof = false;
        for _ in 0..500 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let ts = sockets.get_mut::<smol_tcp::Socket>(th);
            if ts.can_send() && !sent_and_closed {
                let _ = ts.send_slice(b"half-req");
                ts.close();
                sent_and_closed = true;
            }
            if ts.can_recv() {
                let mut b = [0u8; 64];
                if let Ok(n) = ts.recv_slice(&mut b) {
                    got.extend_from_slice(&b[..n]);
                }
            }
            if sent_and_closed && !ts.may_recv() && !ts.can_recv() {
                saw_remote_eof = true;
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if saw_remote_eof && got == b"half-resp" {
                break;
            }
        }
        cancel.cancel();
        let _ = srv.await;
        assert_eq!(got, b"half-resp");
        assert!(saw_remote_eof);
    }

    #[tokio::test]
    async fn tun_stack_udp_multi_destination_routes_independently() {
        let (stack_dev, client_dev) = ChannelTunTransport::pair(128);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack(
            "tun-udp-4t".into(),
            stack_dev,
            1500,
            Arc::new(EchoHandler),
            cancel.clone(),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut udp = smol_udp::Socket::new(
            smol_udp::PacketBuffer::new(vec![smol_udp::PacketMetadata::EMPTY; 8], vec![0u8; 2048]),
            smol_udp::PacketBuffer::new(vec![smol_udp::PacketMetadata::EMPTY; 8], vec![0u8; 2048]),
        );
        udp.bind(50200).unwrap();
        let uh = sockets.add(udp);

        let dst_a = (IpAddress::v4(198, 18, 0, 10), 53);
        let dst_b = (IpAddress::v4(198, 18, 0, 20), 5353);
        let mut sent = false;
        let mut replies = Vec::new();
        for _ in 0..200 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let us = sockets.get_mut::<smol_udp::Socket>(uh);
            if !sent {
                let _ = us.send_slice(b"to-a", dst_a);
                let _ = us.send_slice(b"to-b", dst_b);
                sent = true;
            }
            while let Ok((data, meta)) = us.recv() {
                replies.push((meta.endpoint.addr, meta.endpoint.port, data.to_vec()));
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if replies.len() == 2 {
                break;
            }
        }
        cancel.cancel();
        let _ = srv.await;
        assert!(replies.contains(&(dst_a.0, dst_a.1, b"to-a".to_vec())));
        assert!(replies.contains(&(dst_b.0, dst_b.1, b"to-b".to_vec())));
    }

    #[tokio::test]
    async fn tun_stack_multi_flow_concurrent_transfer() {
        let (stack_dev, client_dev) = ChannelTunTransport::pair(256);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack(
            "tun-4f".into(),
            stack_dev,
            1500,
            Arc::new(EchoHandler),
            cancel.clone(),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let flows = 4usize;
        let len = 64 * 1024usize;
        let mut handles = Vec::new();
        let mut payloads = Vec::new();
        let mut sent = vec![0usize; flows];
        let mut got = (0..flows)
            .map(|_| Vec::with_capacity(len))
            .collect::<Vec<_>>();
        for i in 0..flows {
            let mut tcp = smol_tcp::Socket::new(
                smol_tcp::SocketBuffer::new(vec![0u8; 65535]),
                smol_tcp::SocketBuffer::new(vec![0u8; 65535]),
            );
            tcp.connect(
                iface.context(),
                (IpAddress::v4(93, 184, 216, 34), 8080),
                50300 + i as u16,
            )
            .unwrap();
            handles.push(sockets.add(tcp));
            payloads.push(
                (0..len)
                    .map(|j| ((i * 31 + j) % 251) as u8)
                    .collect::<Vec<_>>(),
            );
        }

        for _ in 0..3000 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            for i in 0..flows {
                let ts = sockets.get_mut::<smol_tcp::Socket>(handles[i]);
                if ts.can_send()
                    && sent[i] < len
                    && let Ok(n) = ts.send_slice(&payloads[i][sent[i]..])
                {
                    sent[i] += n;
                }
                while ts.can_recv() {
                    let mut tmp = [0u8; 8192];
                    if let Ok(n) = ts.recv_slice(&mut tmp)
                        && n > 0
                    {
                        got[i].extend_from_slice(&tmp[..n]);
                    } else {
                        break;
                    }
                }
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(1), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if (0..flows).all(|i| got[i].len() == len) {
                break;
            }
        }
        cancel.cancel();
        let _ = srv.await;
        for i in 0..flows {
            assert_eq!(got[i], payloads[i], "flow {i} payload mismatch");
        }
    }

    #[tokio::test]
    async fn tun_1000_idle_tcp_connections_within_128mib_budget() {
        struct IdleHandler;
        #[async_trait]
        impl SessionHandler for IdleHandler {
            async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        let metrics = Arc::new(TunStackMetrics::new());
        let cfg = TunStackConfig {
            max_half_open_tcp: 1024,
            ..TunStackConfig::default()
        };
        let (stack_dev, client_dev) = ChannelTunTransport::pair(2048);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-1000".into(),
            stack_dev,
            1500,
            Arc::new(IdleHandler),
            cancel.clone(),
            cfg,
            Arc::clone(&metrics),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let target_conns = 1000usize;
        let mut handles = Vec::with_capacity(target_conns);

        // Open in waves of 100 so half-open SYN counts stay small and handshakes finish quickly.
        for wave in 0..10 {
            for i in 0..100 {
                let idx = wave * 100 + i;
                let mut tcp = smol_tcp::Socket::new(
                    smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
                    smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
                );
                tcp.connect(
                    iface.context(),
                    (IpAddress::v4(93, 184, 216, 34), 443),
                    40000 + idx as u16,
                )
                .unwrap();
                handles.push(sockets.add(tcp));
            }
            for _ in 0..200 {
                let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx.pop_front() {
                    client_dev.send_packet(&pkt).await.unwrap();
                }
                while let Ok(Ok(pkt)) =
                    tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
                {
                    dev.rx.push_back(pkt);
                }
                let established = handles
                    .iter()
                    .filter(|&&h| {
                        sockets.get::<smol_tcp::Socket>(h).state() == smol_tcp::State::Established
                    })
                    .count();
                if established == handles.len() {
                    break;
                }
            }
        }

        let active = metrics.active_tcp_flows.load(Ordering::Acquire);
        let allocated = metrics.allocated_tcp_buffer_bytes.load(Ordering::Acquire);
        assert_eq!(active, target_conns, "expected {target_conns} active flows");
        assert!(
            allocated <= 128 * 1024 * 1024,
            "allocated {allocated} bytes exceeds 128 MiB"
        );
        assert_eq!(
            metrics.rejected_syn_budget.load(Ordering::Relaxed),
            0,
            "unexpected budget rejections"
        );

        cancel.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn tun_half_open_syn_limit_enforced() {
        let metrics = Arc::new(TunStackMetrics::new());
        let cfg = TunStackConfig {
            max_half_open_tcp: 8,
            ..TunStackConfig::default()
        };
        let (stack_dev, client_dev) = ChannelTunTransport::pair(64);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-syn-cap".into(),
            stack_dev,
            1500,
            Arc::new(EchoHandler),
            cancel.clone(),
            cfg,
            Arc::clone(&metrics),
        ));

        let checksums = smoltcp::phy::ChecksumCapabilities::default();
        for i in 0..20u16 {
            let tcp_repr = smoltcp::wire::TcpRepr {
                src_port: 51000 + i,
                dst_port: 443,
                control: smoltcp::wire::TcpControl::Syn,
                seq_number: smoltcp::wire::TcpSeqNumber(1000),
                ack_number: None,
                window_len: 4096,
                window_scale: None,
                max_seg_size: Some(1460),
                sack_permitted: false,
                sack_ranges: [None, None, None],
                timestamp: None,
                payload: &[],
            };
            let ip_repr = smoltcp::wire::Ipv4Repr {
                src_addr: std::net::Ipv4Addr::new(198, 19, 0, 2),
                dst_addr: std::net::Ipv4Addr::new(93, 184, 216, 34),
                next_header: smoltcp::wire::IpProtocol::Tcp,
                payload_len: tcp_repr.buffer_len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
            let mut ip_pkt = smoltcp::wire::Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksums);
            let mut tcp_pkt = smoltcp::wire::TcpPacket::new_unchecked(ip_pkt.payload_mut());
            tcp_repr.emit(
                &mut tcp_pkt,
                &IpAddress::from(ip_repr.src_addr),
                &IpAddress::from(ip_repr.dst_addr),
                &checksums,
            );
            client_dev.send_packet(&buf).await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(metrics.half_open_tcp_flows.load(Ordering::Acquire), 8);
        assert_eq!(metrics.rejected_syn_half_open.load(Ordering::Acquire), 12);
        cancel.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn tun_slow_receiver_backpressure_completes_without_unbounded_growth() {
        struct SlowHandler;
        #[async_trait]
        impl SessionHandler for SlowHandler {
            async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                let mut buf = [0u8; 4096];
                let mut got = Vec::new();
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                s.write_all(&(got.len() as u32).to_be_bytes()).await?;
                s.shutdown().await?;
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        let metrics = Arc::new(TunStackMetrics::new());
        let cfg = TunStackConfig {
            base_tcp_socket_buf_bytes: 32 * 1024,
            chan_cap: 4,
            ..TunStackConfig::default()
        };
        let (stack_dev, client_dev) = ChannelTunTransport::pair(64);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-slow".into(),
            stack_dev,
            1500,
            Arc::new(SlowHandler),
            cancel.clone(),
            cfg,
            Arc::clone(&metrics),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
            smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
        );
        tcp.connect(
            iface.context(),
            (IpAddress::v4(93, 184, 216, 34), 80),
            50400,
        )
        .unwrap();
        let th = sockets.add(tcp);

        let payload = vec![0x7Eu8; 160 * 1024];
        let mut sent = 0usize;
        let mut closed = false;
        let mut ack = Vec::new();
        for _ in 0..2000 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let ts = sockets.get_mut::<smol_tcp::Socket>(th);
            while ts.can_send() && sent < payload.len() {
                match ts.send_slice(&payload[sent..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sent += n,
                }
            }
            if sent == payload.len() && !closed && ts.send_queue() == 0 {
                ts.close();
                closed = true;
            }
            if ts.can_recv() {
                let mut b = [0u8; 16];
                if let Ok(n) = ts.recv_slice(&mut b) {
                    ack.extend_from_slice(&b[..n]);
                }
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if ack.len() == 4 {
                break;
            }
        }

        cancel.cancel();
        let _ = srv.await;
        assert_eq!(ack.len(), 4);
        assert_eq!(
            u32::from_be_bytes(ack.try_into().unwrap()) as usize,
            payload.len()
        );
    }

    #[tokio::test]
    async fn tun_udp_queue_overflow_increments_metric() {
        struct StalledUdpHandler;
        #[async_trait]
        impl SessionHandler for StalledUdpHandler {
            async fn handle_tcp(&self, _s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                std::future::pending::<()>().await;
                Ok(())
            }
        }

        let metrics = Arc::new(TunStackMetrics::new());
        let (stack_dev, client_dev) = ChannelTunTransport::pair(256);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-udp-drop".into(),
            stack_dev,
            1500,
            Arc::new(StalledUdpHandler),
            cancel.clone(),
            TunStackConfig::default(),
            Arc::clone(&metrics),
        ));

        let checksums = smoltcp::phy::ChecksumCapabilities::default();
        let udp_repr = smoltcp::wire::UdpRepr {
            src_port: 52000,
            dst_port: 53,
        };
        let payload = [1u8; 32];
        let ip_repr = smoltcp::wire::Ipv4Repr {
            src_addr: std::net::Ipv4Addr::new(198, 19, 0, 2),
            dst_addr: std::net::Ipv4Addr::new(198, 18, 0, 5),
            next_header: smoltcp::wire::IpProtocol::Udp,
            payload_len: udp_repr.header_len() + payload.len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
        let mut ip_pkt = smoltcp::wire::Ipv4Packet::new_unchecked(&mut buf);
        ip_repr.emit(&mut ip_pkt, &checksums);
        let mut udp_pkt = smoltcp::wire::UdpPacket::new_unchecked(ip_pkt.payload_mut());
        udp_repr.emit(
            &mut udp_pkt,
            &IpAddress::from(ip_repr.src_addr),
            &IpAddress::from(ip_repr.dst_addr),
            payload.len(),
            |out| out.copy_from_slice(&payload),
            &checksums,
        );

        for _ in 0..100 {
            client_dev.send_packet(&buf).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(metrics.udp_dropped_packets.load(Ordering::Acquire) > 0);
        cancel.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn tun_half_open_syn_does_not_spawn_handler_and_expires_cleanly() {
        use std::sync::atomic::AtomicUsize;

        let spawned = Arc::new(AtomicUsize::new(0));
        struct CountingHandler(Arc<AtomicUsize>);
        #[async_trait]
        impl SessionHandler for CountingHandler {
            async fn handle_tcp(&self, _s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        let metrics = Arc::new(TunStackMetrics::new());
        let cfg = TunStackConfig {
            half_open_timeout: Duration::from_millis(80),
            ..TunStackConfig::default()
        };
        let (stack_dev, client_dev) = ChannelTunTransport::pair(64);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-half-open-gc".into(),
            stack_dev,
            1500,
            Arc::new(CountingHandler(Arc::clone(&spawned))),
            cancel.clone(),
            cfg,
            Arc::clone(&metrics),
        ));

        let checksums = smoltcp::phy::ChecksumCapabilities::default();
        let tcp_repr = smoltcp::wire::TcpRepr {
            src_port: 53001,
            dst_port: 443,
            control: smoltcp::wire::TcpControl::Syn,
            seq_number: smoltcp::wire::TcpSeqNumber(42),
            ack_number: None,
            window_len: 4096,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = smoltcp::wire::Ipv4Repr {
            src_addr: std::net::Ipv4Addr::new(198, 19, 0, 2),
            dst_addr: std::net::Ipv4Addr::new(93, 184, 216, 34),
            next_header: smoltcp::wire::IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut buf = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let mut ip_pkt = smoltcp::wire::Ipv4Packet::new_unchecked(&mut buf);
        ip_repr.emit(&mut ip_pkt, &checksums);
        let mut tcp_pkt = smoltcp::wire::TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(
            &mut tcp_pkt,
            &IpAddress::from(ip_repr.src_addr),
            &IpAddress::from(ip_repr.dst_addr),
            &checksums,
        );
        client_dev.send_packet(&buf).await.unwrap();

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(spawned.load(Ordering::SeqCst), 0);
        assert_eq!(metrics.half_open_tcp_flows.load(Ordering::Acquire), 1);

        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(spawned.load(Ordering::SeqCst), 0);
        assert_eq!(metrics.half_open_tcp_flows.load(Ordering::Acquire), 0);
        assert_eq!(metrics.active_tcp_flows.load(Ordering::Acquire), 0);
        assert_eq!(
            metrics.allocated_tcp_buffer_bytes.load(Ordering::Acquire),
            0
        );
        assert_eq!(metrics.expired_half_open_tcp.load(Ordering::Acquire), 1);
        cancel.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn tun_byte_budget_pauses_and_resumes_with_metrics() {
        struct DelayedReader;
        #[async_trait]
        impl SessionHandler for DelayedReader {
            async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let mut buf = [0u8; 4096];
                let mut total = 0u32;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n as u32;
                }
                s.write_all(&total.to_be_bytes()).await?;
                s.shutdown().await?;
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        let metrics = Arc::new(TunStackMetrics::new());
        let cfg = TunStackConfig {
            base_tcp_socket_buf_bytes: 32 * 1024,
            max_conn_queue_bytes: 8 * 1024,
            max_total_queue_bytes: 16 * 1024,
            chan_cap: 32,
            ..TunStackConfig::default()
        };
        let (stack_dev, client_dev) = ChannelTunTransport::pair(128);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-byte-budget".into(),
            stack_dev,
            1500,
            Arc::new(DelayedReader),
            cancel.clone(),
            cfg,
            Arc::clone(&metrics),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
            smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
        );
        tcp.connect(
            iface.context(),
            (IpAddress::v4(93, 184, 216, 34), 80),
            50450,
        )
        .unwrap();
        let th = sockets.add(tcp);

        let payload = vec![0x33u8; 48 * 1024];
        let mut sent = 0usize;
        let mut closed = false;
        let mut ack = Vec::new();
        for _ in 0..2000 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let ts = sockets.get_mut::<smol_tcp::Socket>(th);
            while ts.can_send() && sent < payload.len() {
                match ts.send_slice(&payload[sent..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sent += n,
                }
            }
            if sent == payload.len() && !closed && ts.send_queue() == 0 {
                ts.close();
                closed = true;
            }
            if ts.can_recv() {
                let mut b = [0u8; 16];
                if let Ok(n) = ts.recv_slice(&mut b) {
                    ack.extend_from_slice(&b[..n]);
                }
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if ack.len() == 4 {
                break;
            }
        }
        assert_eq!(
            u32::from_be_bytes(ack.try_into().unwrap()) as usize,
            payload.len()
        );
        assert!(metrics.peak_queued_bytes.load(Ordering::Relaxed) > 0);
        assert!(
            metrics.peak_queued_bytes.load(Ordering::Relaxed) <= cfg.max_conn_queue_bytes,
            "peak {} exceeded conn budget {}",
            metrics.peak_queued_bytes.load(Ordering::Relaxed),
            cfg.max_conn_queue_bytes
        );
        assert!(
            metrics.peak_queued_bytes.load(Ordering::Relaxed) <= cfg.max_total_queue_bytes,
            "peak {} exceeded global budget {}",
            metrics.peak_queued_bytes.load(Ordering::Relaxed),
            cfg.max_total_queue_bytes
        );
        assert!(metrics.backpressure_events.load(Ordering::Relaxed) > 0);
        cancel.cancel();
        let _ = srv.await;
        assert_eq!(metrics.queued_bytes.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn tun_strict_budget_bidirectional_and_abrupt_close_release() {
        struct DuplexHandler {
            tx_payload: Vec<u8>,
            slow_read: bool,
        }
        #[async_trait]
        impl SessionHandler for DuplexHandler {
            async fn handle_tcp(&self, s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                let tx_data = self.tx_payload.clone();
                let (mut r, mut w) = tokio::io::split(s);
                let slow = self.slow_read;
                let writer = tokio::spawn(async move {
                    let _ = w.write_all(&tx_data).await;
                    let _ = w.shutdown().await;
                });
                let mut buf = [0u8; 2048];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if slow {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                let _ = writer.await;
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        // 1. Bidirectional heavy RX+TX under tight per-conn and global budgets (2 concurrent flows).
        let metrics = Arc::new(TunStackMetrics::new());
        let cfg = TunStackConfig {
            base_tcp_socket_buf_bytes: 32 * 1024,
            max_conn_queue_bytes: 6 * 1024,
            max_total_queue_bytes: 10 * 1024,
            chan_cap: 16,
            ..TunStackConfig::default()
        };
        let (stack_dev, client_dev) = ChannelTunTransport::pair(128);
        let cancel = CancellationToken::new();
        let tx_payload = vec![0x5Au8; 40 * 1024];
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-strict-bi".into(),
            stack_dev,
            1500,
            Arc::new(DuplexHandler {
                tx_payload: tx_payload.clone(),
                slow_read: false,
            }),
            cancel.clone(),
            cfg,
            Arc::clone(&metrics),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));
        let mut sockets = SocketSet::new(vec![]);
        let mut handles = Vec::new();
        for p in [51001u16, 51002u16] {
            let mut tcp = smol_tcp::Socket::new(
                smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
                smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
            );
            tcp.connect(iface.context(), (IpAddress::v4(93, 184, 216, 34), 80), p)
                .unwrap();
            handles.push(sockets.add(tcp));
        }

        let rx_payload = vec![0xA5u8; 40 * 1024];
        let mut sent = [0usize; 2];
        let mut recv = [0usize; 2];
        let mut closed = [false; 2];
        for _ in 0..3000 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            for (i, &h) in handles.iter().enumerate() {
                let ts = sockets.get_mut::<smol_tcp::Socket>(h);
                while ts.can_send() && sent[i] < rx_payload.len() {
                    match ts.send_slice(&rx_payload[sent[i]..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => sent[i] += n,
                    }
                }
                if sent[i] == rx_payload.len() && !closed[i] && ts.send_queue() == 0 {
                    ts.close();
                    closed[i] = true;
                }
                while ts.can_recv() {
                    let mut b = [0u8; 4096];
                    match ts.recv_slice(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => recv[i] += n,
                    }
                }
            }
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if recv[0] == tx_payload.len() && recv[1] == tx_payload.len() {
                break;
            }
        }
        assert_eq!(recv[0], tx_payload.len());
        assert_eq!(recv[1], tx_payload.len());
        let peak = metrics.peak_queued_bytes.load(Ordering::Relaxed);
        assert!(peak > 0);
        assert!(
            peak <= cfg.max_total_queue_bytes,
            "bidirectional peak {peak} exceeded global budget {}",
            cfg.max_total_queue_bytes
        );
        cancel.cancel();
        let _ = srv.await;
        assert_eq!(metrics.queued_bytes.load(Ordering::Acquire), 0);

        // 2. Slow receiver + abrupt disconnect releases 100% of reserved budget.
        let metrics2 = Arc::new(TunStackMetrics::new());
        let (stack_dev2, client_dev2) = ChannelTunTransport::pair(64);
        let cancel2 = CancellationToken::new();
        let srv2 = tokio::spawn(run_tun_stack_with_config(
            "tun-abrupt".into(),
            stack_dev2,
            1500,
            Arc::new(DuplexHandler {
                tx_payload: vec![0x77u8; 32 * 1024],
                slow_read: true,
            }),
            cancel2.clone(),
            cfg,
            Arc::clone(&metrics2),
        ));
        let mut dev2 = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface2 = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev2,
            SmolInstant::now(),
        );
        iface2.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface2
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));
        let mut sockets2 = SocketSet::new(vec![]);
        let mut tcp2 = smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
            smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
        );
        tcp2.connect(
            iface2.context(),
            (IpAddress::v4(93, 184, 216, 34), 80),
            51009,
        )
        .unwrap();
        let th2 = sockets2.add(tcp2);
        for round in 0..80 {
            let _ = iface2.poll(SmolInstant::now(), &mut dev2, &mut sockets2);
            let ts = sockets2.get_mut::<smol_tcp::Socket>(th2);
            if ts.can_send() {
                let _ = ts.send_slice(&[0x11u8; 4096]);
            }
            if round == 40 {
                ts.abort();
            }
            let _ = iface2.poll(SmolInstant::now(), &mut dev2, &mut sockets2);
            while let Some(pkt) = dev2.tx.pop_front() {
                client_dev2.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev2.recv_packet()).await
            {
                dev2.rx.push_back(pkt);
            }
        }
        assert!(
            metrics2.peak_queued_bytes.load(Ordering::Relaxed) <= cfg.max_conn_queue_bytes,
            "abrupt close peak exceeded conn budget"
        );
        cancel2.cancel();
        let _ = srv2.await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(metrics2.queued_bytes.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn tun_early_tx_response_never_deadlocks_under_saturated_rx() {
        struct EarlyReplyHandler;
        #[async_trait]
        impl SessionHandler for EarlyReplyHandler {
            async fn handle_tcp(&self, mut s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                // Give the client time to fill the RX budget completely before replying.
                tokio::time::sleep(Duration::from_millis(60)).await;
                tokio::time::timeout(Duration::from_millis(500), s.write_all(&[0xAA]))
                    .await
                    .expect("early 1-byte TX reply timed out under saturated RX")?;
                let mut buf = [0u8; 4096];
                let mut total = 0u32;
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n as u32;
                }
                s.write_all(&total.to_be_bytes()).await?;
                s.shutdown().await?;
                Ok(())
            }
            async fn handle_udp(
                &self,
                _c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                Ok(())
            }
        }

        for (conn_k, global_k) in [(64usize, 128usize), (8, 16), (16, 8)] {
            let metrics = Arc::new(TunStackMetrics::new());
            let cfg = TunStackConfig {
                base_tcp_socket_buf_bytes: 32 * 1024,
                max_conn_queue_bytes: conn_k * 1024,
                max_total_queue_bytes: global_k * 1024,
                chan_cap: 32,
                ..TunStackConfig::default()
            };
            let (stack_dev, client_dev) = ChannelTunTransport::pair(128);
            let cancel = CancellationToken::new();
            let srv = tokio::spawn(run_tun_stack_with_config(
                "tun-early-reply".into(),
                stack_dev,
                1500,
                Arc::new(EarlyReplyHandler),
                cancel.clone(),
                cfg,
                Arc::clone(&metrics),
            ));

            let mut dev = TestDev {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
            };
            let mut iface = Interface::new(
                IfaceConfig::new(HardwareAddress::Ip),
                &mut dev,
                SmolInstant::now(),
            );
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
            });
            let _ = iface
                .routes_mut()
                .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut tcp = smol_tcp::Socket::new(
                smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
                smol_tcp::SocketBuffer::new(vec![0u8; 32 * 1024]),
            );
            tcp.connect(
                iface.context(),
                (IpAddress::v4(93, 184, 216, 34), 80),
                52000 + conn_k as u16,
            )
            .unwrap();
            let th = sockets.add(tcp);

            let payload = vec![0x33u8; 48 * 1024];
            let mut sent = 0usize;
            let mut closed = false;
            let mut ack = Vec::new();
            for _ in 0..2500 {
                let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
                let ts = sockets.get_mut::<smol_tcp::Socket>(th);
                while ts.can_send() && sent < payload.len() {
                    match ts.send_slice(&payload[sent..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => sent += n,
                    }
                }
                if sent == payload.len() && !closed && ts.send_queue() == 0 {
                    ts.close();
                    closed = true;
                }
                if ts.can_recv() {
                    let mut b = [0u8; 16];
                    if let Ok(n) = ts.recv_slice(&mut b) {
                        ack.extend_from_slice(&b[..n]);
                    }
                }
                let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
                while let Some(pkt) = dev.tx.pop_front() {
                    client_dev.send_packet(&pkt).await.unwrap();
                }
                while let Ok(Ok(pkt)) =
                    tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
                {
                    dev.rx.push_back(pkt);
                }
                if ack.len() == 5 {
                    break;
                }
            }
            let mut expected = vec![0xAAu8];
            expected.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            assert_eq!(
                ack, expected,
                "case ({conn_k}K, {global_k}K) failed early reply"
            );
            let peak = metrics.peak_queued_bytes.load(Ordering::Relaxed);
            assert!(
                peak <= cfg.max_conn_queue_bytes.min(cfg.max_total_queue_bytes),
                "case ({conn_k}K, {global_k}K): peak {peak} exceeded cap"
            );
            cancel.cancel();
            let _ = srv.await;
            assert_eq!(metrics.queued_bytes.load(Ordering::Acquire), 0);
        }
    }

    #[tokio::test]
    async fn tun_idle_established_flows_removed_from_timer_set() {
        let metrics = Arc::new(TunStackMetrics::new());
        let (stack_dev, client_dev) = ChannelTunTransport::pair(256);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack_with_config(
            "tun-idle-timer".into(),
            stack_dev,
            1500,
            Arc::new(EchoHandler),
            cancel.clone(),
            TunStackConfig::default(),
            Arc::clone(&metrics),
        ));

        let mut dev = TestDev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut dev,
            SmolInstant::now(),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(198, 19, 0, 2), 30));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(std::net::Ipv4Addr::new(198, 19, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut handles = Vec::with_capacity(32);
        for i in 0..32u16 {
            let mut tcp = smol_tcp::Socket::new(
                smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
                smol_tcp::SocketBuffer::new(vec![0u8; 4096]),
            );
            tcp.connect(
                iface.context(),
                (IpAddress::v4(93, 184, 216, 34), 443),
                53000 + i,
            )
            .unwrap();
            handles.push(sockets.add(tcp));
        }

        for _ in 0..300 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            let est = handles
                .iter()
                .filter(|&&h| {
                    sockets.get::<smol_tcp::Socket>(h).state() == smol_tcp::State::Established
                })
                .count();
            if est == 32 && metrics.active_timer_flows.load(Ordering::Relaxed) == 0 {
                break;
            }
        }
        assert_eq!(metrics.established_tcp_flows.load(Ordering::Relaxed), 32);
        assert_eq!(
            metrics.active_timer_flows.load(Ordering::Relaxed),
            0,
            "idle established flows must be removed from timer_ids"
        );

        // Sending data on one flow still works and returns active_timer_flows to 0.
        let h0 = handles[0];
        sockets
            .get_mut::<smol_tcp::Socket>(h0)
            .send_slice(b"wake-timer")
            .unwrap();
        let mut echoed = Vec::new();
        for _ in 0..200 {
            let _ = iface.poll(SmolInstant::now(), &mut dev, &mut sockets);
            let s = sockets.get_mut::<smol_tcp::Socket>(h0);
            if s.can_recv() {
                let mut b = [0u8; 32];
                if let Ok(n) = s.recv_slice(&mut b) {
                    echoed.extend_from_slice(&b[..n]);
                }
            }
            while let Some(pkt) = dev.tx.pop_front() {
                client_dev.send_packet(&pkt).await.unwrap();
            }
            while let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(2), client_dev.recv_packet()).await
            {
                dev.rx.push_back(pkt);
            }
            if echoed == b"wake-timer" && metrics.active_timer_flows.load(Ordering::Relaxed) == 0 {
                break;
            }
        }
        assert_eq!(echoed, b"wake-timer");
        assert_eq!(metrics.active_timer_flows.load(Ordering::Relaxed), 0);

        cancel.cancel();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn tun_udp_closed_session_recreates_immediately() {
        use std::sync::atomic::AtomicUsize;

        let sessions = Arc::new(AtomicUsize::new(0));
        struct OneShotUdp(Arc<AtomicUsize>);
        #[async_trait]
        impl SessionHandler for OneShotUdp {
            async fn handle_tcp(&self, _s: ProxyStream, _meta: SessionMetadata) -> Result<()> {
                Ok(())
            }
            async fn handle_udp(
                &self,
                c: Box<dyn PacketConn>,
                _meta: SessionMetadata,
            ) -> Result<()> {
                let id = self.0.fetch_add(1, Ordering::SeqCst) as u8 + 1;
                if let Ok(mut pkt) = c.recv_packet().await {
                    pkt.src = Some(pkt.dst.clone());
                    pkt.payload = bytes::Bytes::from(vec![id]);
                    c.send_packet(pkt).await?;
                }
                Ok(())
            }
        }

        let (stack_dev, client_dev) = ChannelTunTransport::pair(64);
        let cancel = CancellationToken::new();
        let srv = tokio::spawn(run_tun_stack(
            "tun-udp-recreate".into(),
            stack_dev,
            1500,
            Arc::new(OneShotUdp(Arc::clone(&sessions))),
            cancel.clone(),
        ));

        let checksums = smoltcp::phy::ChecksumCapabilities::default();
        let make_pkt = || {
            let udp_repr = smoltcp::wire::UdpRepr {
                src_port: 54000,
                dst_port: 53,
            };
            let payload = [0xAAu8; 4];
            let ip_repr = smoltcp::wire::Ipv4Repr {
                src_addr: std::net::Ipv4Addr::new(198, 19, 0, 2),
                dst_addr: std::net::Ipv4Addr::new(198, 18, 0, 9),
                next_header: smoltcp::wire::IpProtocol::Udp,
                payload_len: udp_repr.header_len() + payload.len(),
                hop_limit: 64,
            };
            let mut buf = vec![0u8; ip_repr.buffer_len() + udp_repr.header_len() + payload.len()];
            let mut ip_pkt = smoltcp::wire::Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &checksums);
            let mut udp_pkt = smoltcp::wire::UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::from(ip_repr.src_addr),
                &IpAddress::from(ip_repr.dst_addr),
                payload.len(),
                |out| out.copy_from_slice(&payload),
                &checksums,
            );
            buf
        };

        client_dev.send_packet(&make_pkt()).await.unwrap();
        let r1 = tokio::time::timeout(Duration::from_secs(2), client_dev.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1[r1.len() - 1], 1);
        tokio::time::sleep(Duration::from_millis(30)).await;

        client_dev.send_packet(&make_pkt()).await.unwrap();
        let r2 = tokio::time::timeout(Duration::from_secs(2), client_dev.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r2[r2.len() - 1], 2);
        assert_eq!(sessions.load(Ordering::SeqCst), 2);
        cancel.cancel();
        let _ = srv.await;
    }
}
