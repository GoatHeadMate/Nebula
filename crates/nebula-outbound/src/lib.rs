//! Outbound protocol implementations and dependency-ordered registry for Nebula.

#![forbid(unsafe_code)]

pub mod anytls;
pub mod direct;
pub mod dns_out;
pub mod http;
pub mod hysteria2;
pub mod mieru;
pub mod mux;
pub mod registry;
pub mod reject;
pub mod shadowsocks;
pub mod snell;
pub mod socks5;
pub mod ssh;
pub mod trojan;
pub mod tuic;
pub mod uot;
pub mod vision;
pub mod vless;
pub mod vmess;
pub mod wireguard;

pub use anytls::AnyTlsOutbound;
pub use direct::DirectOutbound;
pub use dns_out::DnsOutbound;
pub use http::HttpOutbound;
pub use hysteria2::{
    BrutalConfig, BrutalController, Hysteria2Outbound, QuinnBiStream, SalamanderObfs,
    SalamanderUdpSocket,
};
pub use mieru::{MieruOutbound, derive_mieru_key};
pub use mux::{MuxOutbound, SING_MUX_MAGIC_HOST};
pub use registry::OutboundRegistry;
pub use reject::{RejectDropOutbound, RejectOutbound};
pub use shadowsocks::{ShadowsocksOutbound, SsCipher, evp_bytes_to_key};
pub use snell::{SnellOutbound, argon2id_snell_key};
pub use socks5::Socks5Outbound;
pub use ssh::SshOutbound;
pub use trojan::TrojanOutbound;
pub use tuic::{TuicOutbound, TuicUdpMode};
pub use uot::{UOT_V2_MAGIC_HOST, UotPacketConn};
pub use vision::VisionStream;
pub use vless::VlessOutbound;
pub use vmess::{VmessCipher, VmessOutbound, vmess_kdf};
pub use wireguard::{
    ReplayWindow, VirtualIpDevice, WireGuardOutbound, WireGuardSession, consume_handshake_response,
    create_handshake_initiation, respond_handshake,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;
    use nebula_config::TlsConfig;
    use nebula_core::{
        DnsResolver, Network, Outbound, Packet, ResolveStrategy, Result, SessionMetadata,
        TargetAddr,
    };
    use nebula_transport::DirectDialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    struct DummyDns;
    #[async_trait]
    impl DnsResolver for DummyDns {
        async fn resolve_ips(&self, _h: &str, _s: ResolveStrategy) -> Result<Vec<IpAddr>> {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
        async fn resolve_v4(&self, _h: &str) -> Result<Vec<Ipv4Addr>> {
            Ok(vec![Ipv4Addr::LOCALHOST])
        }
        async fn resolve_v6(&self, _h: &str) -> Result<Vec<Ipv6Addr>> {
            Ok(vec![])
        }
        fn lookup_fake_ip(&self, _ip: IpAddr) -> Option<String> {
            None
        }
        fn is_fake_ip(&self, _ip: IpAddr) -> bool {
            false
        }
        async fn exchange_raw(&self, query: &[u8]) -> Result<Vec<u8>> {
            Ok(query.to_vec())
        }
    }

    fn meta(dst: &TargetAddr) -> SessionMetadata {
        SessionMetadata::new(
            "t",
            "t",
            Network::Tcp,
            "127.0.0.1:40000".parse().unwrap(),
            dst.clone(),
        )
    }

    #[tokio::test]
    async fn direct_tcp_udp_reject_and_dns_outbounds() {
        // TCP echo
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            let _ = s.shutdown().await;
        });

        let direct =
            DirectOutbound::new("direct", Some(Arc::new(DummyDns)), None, None, true, true);
        let target = TargetAddr::from_socket_addr(tcp_addr);
        let mut s = direct.dial_tcp(&target, &meta(&target)).await.unwrap();
        s.write_all(b"direct-tcp").await.unwrap();
        let mut buf = [0u8; 10];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"direct-tcp");

        // UDP echo
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let udp_srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });
        let udp_dst = TargetAddr::from_socket_addr(udp_addr);
        let pc = direct.dial_udp(&udp_dst, &meta(&udp_dst)).await.unwrap();
        let mut reply = None;
        for _ in 0..3 {
            pc.send_packet(Packet {
                src: None,
                dst: udp_dst.clone(),
                payload: Bytes::from_static(b"direct-udp"),
            })
            .await
            .unwrap();
            if let Ok(Ok(pkt)) =
                tokio::time::timeout(Duration::from_millis(500), pc.recv_packet()).await
            {
                reply = Some(pkt);
                break;
            }
        }
        let reply = reply.expect("direct UDP echo timed out after 3 attempts");
        assert_eq!(&reply.payload[..], b"direct-udp");
        udp_srv_task.abort();

        // Reject
        let rej = RejectOutbound::new("reject");
        assert!(rej.dial_tcp(&target, &meta(&target)).await.is_err());

        // RejectDrop silently drops UDP packets
        let rej_drop = RejectDropOutbound::new("reject_drop");
        assert!(rej_drop.dial_tcp(&target, &meta(&target)).await.is_err());
        let drop_pc = rej_drop.dial_udp(&target, &meta(&target)).await.unwrap();
        assert!(
            drop_pc
                .send_packet(Packet {
                    src: None,
                    dst: target.clone(),
                    payload: Bytes::from_static(b"quic-dropped"),
                })
                .await
                .is_ok()
        );
        drop_pc.close().await.unwrap();

        // Virtual DNS
        let dns_out = DnsOutbound::new("dns", Arc::new(DummyDns));
        let dns_pc = dns_out.dial_udp(&target, &meta(&target)).await.unwrap();
        dns_pc
            .send_packet(Packet {
                src: None,
                dst: target,
                payload: Bytes::from_static(b"dns-wire"),
            })
            .await
            .unwrap();
        let dns_resp = dns_pc.recv_packet().await.unwrap();
        assert_eq!(&dns_resp.payload[..], b"dns-wire");
    }

    #[tokio::test]
    async fn http_connect_outbound() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let n = s.read(&mut req).await.unwrap();
            let req_str = String::from_utf8_lossy(&req[..n]);
            assert!(req_str.starts_with("CONNECT example.com:443 HTTP/1.1"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut data = [0u8; 32];
            let m = s.read(&mut data).await.unwrap();
            s.write_all(&data[..m]).await.unwrap();
            let _ = s.shutdown().await;
        });

        let dialer = Arc::new(DirectDialer::new(
            None,
            None,
            None,
            false,
            Duration::from_secs(3),
        ));
        let http_out = HttpOutbound::new(
            "http",
            TargetAddr::from_socket_addr(proxy_addr),
            Some("u".into()),
            Some("p".into()),
            TlsConfig::default(),
            dialer,
        );
        let dst = TargetAddr::from_domain("example.com", 443);
        let mut s = http_out.dial_tcp(&dst, &meta(&dst)).await.unwrap();
        s.write_all(b"tunnel-ok").await.unwrap();
        let mut buf = [0u8; 9];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"tunnel-ok");
    }

    #[tokio::test]
    async fn registry_late_dialer_proxy_resolves_through_group() {
        use nebula_config::{OutboundCommon, OutboundConfig, OutboundKind};
        use std::collections::HashMap;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await.unwrap();
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut b = [0u8; 16];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(&b[..n]).await.unwrap();
            let _ = s.shutdown().await;
        });

        let late_slot = Arc::new(parking_lot::RwLock::new(std::sync::Weak::new()));
        let cfg = vec![OutboundConfig {
            tag: "chained".into(),
            common: OutboundCommon {
                dialer_proxy: Some("fake-group".into()),
                ..OutboundCommon::default()
            },
            kind: OutboundKind::Http {
                server: "127.0.0.1".into(),
                port: addr.port(),
                username: None,
                password: None,
                tls: TlsConfig::default(),
            },
        }];
        let reg = OutboundRegistry::build_with_late_slot(
            &cfg,
            Arc::new(DummyDns),
            false,
            Arc::clone(&late_slot),
        )
        .unwrap();
        let mut map: HashMap<String, Arc<dyn Outbound>> = reg.into_map();
        map.insert(
            "fake-group".into(),
            Arc::new(DirectOutbound::new(
                "fake-group",
                Some(Arc::new(DummyDns)),
                None,
                None,
                false,
                true,
            )),
        );
        let map = Arc::new(map);
        *late_slot.write() = Arc::downgrade(&map);

        let chained = map.get("chained").unwrap();
        let dst = TargetAddr::from_domain("target.local", 80);
        let mut s = chained.dial_tcp(&dst, &meta(&dst)).await.unwrap();
        s.write_all(b"late-ok").await.unwrap();
        let mut got = [0u8; 7];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"late-ok");
    }

    #[tokio::test]
    async fn hundred_idle_waiting_udp_sockets_hold_zero_pool_bytes() {
        use nebula_core::UdpBufPool;

        let direct =
            DirectOutbound::new("direct", Some(Arc::new(DummyDns)), None, None, false, true);
        let dst = TargetAddr::from_socket_addr("127.0.0.1:9".parse().unwrap());
        let mut conns = Vec::with_capacity(100);
        let mut tasks = Vec::with_capacity(100);
        for _ in 0..100 {
            let pc = Arc::new(direct.dial_udp(&dst, &meta(&dst)).await.unwrap());
            conns.push(Arc::clone(&pc));
            tasks.push(tokio::spawn(async move { pc.recv_packet().await }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            UdpBufPool::global().in_use_bytes(),
            0,
            "idle waiting UDP sockets must not hold pooled receive buffers"
        );
        assert_eq!(UdpBufPool::global().in_use_buffers(), 0);

        // Verify waking one socket delivers the datagram cleanly.
        let target_addr = conns[0].local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(b"udp-wake-ok", target_addr).await.unwrap();
        let pkt = tokio::time::timeout(Duration::from_secs(2), tasks.swap_remove(0))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&pkt.payload[..], b"udp-wake-ok");
        assert_eq!(UdpBufPool::global().in_use_bytes(), 0);

        for t in tasks {
            t.abort();
        }
    }
}
