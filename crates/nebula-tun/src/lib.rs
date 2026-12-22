//! Linux `/dev/net/tun` virtual network interface inbound and `smoltcp` `any_ip` stack.

#![deny(unsafe_code)]

pub mod device;
pub mod stack;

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
pub use stack::run_tun_stack;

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
        configure_interface_commands(
            &self.interface_name,
            self.ipv4_cidr,
            self.ipv6_cidr,
            self.mtu,
            self.auto_route,
            self.strict_route,
        )
    }

    /// Returns the best-effort shell commands to remove routes installed by [`Self::setup_commands`].
    pub fn teardown_commands(&self) -> Vec<Vec<String>> {
        teardown_interface_commands(
            &self.interface_name,
            self.ipv6_cidr,
            self.auto_route,
            self.strict_route,
        )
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
        {
            let dev = Arc::new(LinuxTunDevice::open(&self.interface_name)?);
            info!(iface = %dev.name(), mtu = self.mtu, "opened Linux TUN device");
            if self.auto_route {
                for cmd in self.setup_commands() {
                    if let Some((bin, args)) = cmd.split_first() {
                        let _ = std::process::Command::new(bin).args(args).status();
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
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cancel;
            Err(nebula_core::NebulaError::Unsupported(
                "TUN device is only supported on Linux".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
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
}
